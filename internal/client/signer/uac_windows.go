//go:build windows

package signer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"github.com/yxd0379/sudo-helper/pkg/crypto"
)

const (
	// Non-inheritable RX for Users lets non-elevated CLI check file existence without
	// writing to the directory or reading individual admin-only .wrap files.
	wrapDirSDDL  = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;BU)"
	wrapFileSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"

	cryptProtectUIForbidden  = 0x1
	cryptProtectLocalMachine = 0x4

	sddlRevision1             = 1
	seFileObject              = 1
	daclSecurityInformation   = 0x00000004
	protectedDaclSecurityInfo = 0x80000000
	fileAttrReparsePoint      = 0x00000400

	tokenQuery          = 0x0008
	tokenElevationClass = 20

	seeMaskNoCloseProcess = 0x00000040
	seeMaskNoAsync        = 0x00000100
	coInitApartment       = 0x2
	coInitDisableOLE1DDE  = 0x4
	swHide                = 0
	waitTimeout           = 0x00000102

	errCancelledCode       = 1223
	errInsufficientBufCode = 122
	credUIWinGeneric       = 0x00000001

	mbYesNo         = 0x00000004
	mbIconWarning   = 0x00000030
	mbDefButton2    = 0x00000100
	mbSetForeground = 0x00010000
	mbTopMost       = 0x00040000
	idYes           = 6
)

var (
	advapi32DLL = syscall.NewLazyDLL("advapi32.dll")
	crypt32DLL  = syscall.NewLazyDLL("crypt32.dll")
	creduiDLL   = syscall.NewLazyDLL("credui.dll")
	kernel32DLL = syscall.NewLazyDLL("kernel32.dll")
	ole32DLL    = syscall.NewLazyDLL("ole32.dll")
	shell32DLL  = syscall.NewLazyDLL("shell32.dll")
	user32DLL   = syscall.NewLazyDLL("user32.dll")

	procConvertStringSDToSDW       = advapi32DLL.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSecurityDescriptorDacl  = advapi32DLL.NewProc("GetSecurityDescriptorDacl")
	procSetNamedSecurityInfoW      = advapi32DLL.NewProc("SetNamedSecurityInfoW")
	procGetTokenInformation        = advapi32DLL.NewProc("GetTokenInformation")
	procCryptProtectData           = crypt32DLL.NewProc("CryptProtectData")
	procCryptUnprotectData         = crypt32DLL.NewProc("CryptUnprotectData")
	procCredUIPromptForWindowsCred = creduiDLL.NewProc("CredUIPromptForWindowsCredentialsW")
	procCredPackAuthBufferW        = creduiDLL.NewProc("CredPackAuthenticationBufferW")
	procCredUnPackAuthBufferW      = creduiDLL.NewProc("CredUnPackAuthenticationBufferW")
	procLocalFree                  = kernel32DLL.NewProc("LocalFree")
	procCoInitializeEx             = ole32DLL.NewProc("CoInitializeEx")
	procCoUninitialize             = ole32DLL.NewProc("CoUninitialize")
	procCoTaskMemFree              = ole32DLL.NewProc("CoTaskMemFree")
	procShellExecuteExW            = shell32DLL.NewProc("ShellExecuteExW")
	procMessageBoxW                = user32DLL.NewProc("MessageBoxW")
	procSetProcessDpiAwarenessCtx  = user32DLL.NewProc("SetProcessDpiAwarenessContext")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func (b *dataBlob) copyAndFree() []byte {
	if b.pbData == nil {
		return nil
	}
	defer func() {
		if b.cbData > 0 {
			crypto.ZeroBytes(unsafe.Slice(b.pbData, b.cbData))
		}
		_, _, _ = procLocalFree.Call(uintptr(unsafe.Pointer(b.pbData)))
		b.pbData = nil
		b.cbData = 0
	}()
	if b.cbData == 0 {
		return nil
	}
	out := make([]byte, b.cbData)
	copy(out, unsafe.Slice(b.pbData, b.cbData))
	return out
}

func newDataBlob(b []byte) dataBlob {
	if len(b) == 0 {
		return dataBlob{}
	}
	return dataBlob{cbData: uint32(len(b)), pbData: &b[0]}
}

func dpapiEntropy(keyID string) []byte {
	return []byte("sudo-helper-winwrap:" + keyID)
}

func dpapiProtect(plain, entropy []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, errors.New("dpapi input must not be empty")
	}
	inBlob := newDataBlob(plain)
	entBlob := newDataBlob(entropy)
	var outBlob dataBlob
	r1, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&inBlob)), 0,
		uintptr(unsafe.Pointer(&entBlob)), 0, 0,
		cryptProtectUIForbidden|cryptProtectLocalMachine,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("CryptProtectData: %w", err)
	}
	return outBlob.copyAndFree(), nil
}

func dpapiUnprotect(protected, entropy []byte) ([]byte, error) {
	if len(protected) == 0 {
		return nil, errors.New("empty dpapi payload")
	}
	inBlob := newDataBlob(protected)
	entBlob := newDataBlob(entropy)
	var outBlob dataBlob
	r1, _, err := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&inBlob)), 0,
		uintptr(unsafe.Pointer(&entBlob)), 0, 0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("CryptUnprotectData: %w", err)
	}
	return outBlob.copyAndFree(), nil
}

func winWrapRootDir() (string, error) {
	pd := strings.TrimSpace(os.Getenv("ProgramData"))
	if pd == "" || !filepath.IsAbs(pd) {
		return "", errors.New("ProgramData environment variable is unset or not absolute")
	}
	return filepath.Join(pd, "sudo-helper"), nil
}

// WinWrapPath returns the admin-only wrapping key path in %ProgramData%\sudo-helper\keys.
func WinWrapPath(keyID string) (string, error) {
	if keyID == "" {
		keyID = "default"
	}
	if !isSafeKeyID(keyID) {
		return "", fmt.Errorf("invalid key identifier %q", keyID)
	}
	root, err := winWrapRootDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "keys", keyID+".wrap"), nil
}

// HasWinWrap reports whether keyID has an admin-protected UAC wrapping key.
func HasWinWrap(keyID string) (bool, error) {
	p, err := WinWrapPath(keyID)
	if err != nil {
		return false, err
	}
	info, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if errors.Is(err, os.ErrPermission) {
			return true, nil
		}
		return false, err
	}
	return info.Mode().IsRegular(), nil
}

func parseSDDL(sddl string) (uintptr, func(), error) {
	ptr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return 0, nil, err
	}
	var sd uintptr
	r1, _, callErr := procConvertStringSDToSDW.Call(
		uintptr(unsafe.Pointer(ptr)),
		sddlRevision1,
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	if r1 == 0 {
		return 0, nil, fmt.Errorf("parse SDDL: %w", callErr)
	}
	return sd, func() { _, _, _ = procLocalFree.Call(sd) }, nil
}

func ensureNotReparsePoint(path string) error {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := syscall.GetFileAttributes(p)
	if err != nil {
		if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return err
	}
	if attrs&fileAttrReparsePoint != 0 {
		return fmt.Errorf("refusing symlink or reparse point: %s", path)
	}
	return nil
}

func ensureAdminDir(path string) error {
	if err := ensureNotReparsePoint(path); err != nil {
		return err
	}
	if err := os.MkdirAll(path, 0755); err != nil {
		return err
	}
	if err := ensureNotReparsePoint(path); err != nil {
		return err
	}
	sd, freeSD, err := parseSDDL(wrapDirSDDL)
	if err != nil {
		return err
	}
	defer freeSD()

	var present, defaulted int32
	var dacl uintptr
	r1, _, callErr := procGetSecurityDescriptorDacl.Call(
		sd,
		uintptr(unsafe.Pointer(&present)),
		uintptr(unsafe.Pointer(&dacl)),
		uintptr(unsafe.Pointer(&defaulted)),
	)
	if r1 == 0 || present == 0 {
		return fmt.Errorf("extract directory DACL: %w", callErr)
	}
	namePtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	rc, _, _ := procSetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(namePtr)),
		seFileObject,
		daclSecurityInformation|protectedDaclSecurityInfo,
		0, 0, dacl, 0,
	)
	if rc != 0 {
		return fmt.Errorf("SetNamedSecurityInfoW(%s): error %d", path, rc)
	}
	return nil
}

// writeAdminOnlyFile writes data atomically using a protected SYSTEM+Administrators DACL from creation.
func writeAdminOnlyFile(path string, data []byte) error {
	if err := ensureNotReparsePoint(path); err != nil {
		return err
	}
	sd, freeSD, err := parseSDDL(wrapFileSDDL)
	if err != nil {
		return err
	}
	defer freeSD()

	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	tmpPtr, err := syscall.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	sa := syscall.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(syscall.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	h, err := syscall.CreateFile(
		tmpPtr,
		syscall.GENERIC_WRITE,
		0,
		&sa,
		syscall.CREATE_ALWAYS,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return fmt.Errorf("create protected file %s: %w", tmp, err)
	}
	f := os.NewFile(uintptr(h), tmp)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func saveWinWrapSecret(keyID string, secret []byte) error {
	root, err := winWrapRootDir()
	if err != nil {
		return err
	}
	keysDir := filepath.Join(root, "keys")
	if err := ensureAdminDir(root); err != nil {
		return err
	}
	if err := ensureAdminDir(keysDir); err != nil {
		return err
	}
	dst, err := WinWrapPath(keyID)
	if err != nil {
		return err
	}
	protected, err := dpapiProtect(secret, dpapiEntropy(keyID))
	if err != nil {
		return err
	}
	return writeAdminOnlyFile(dst, protected)
}

func loadWinWrapSecret(keyID string) ([]byte, error) {
	root, err := winWrapRootDir()
	if err != nil {
		return nil, err
	}
	if err := ensureNotReparsePoint(root); err != nil {
		return nil, err
	}
	if err := ensureNotReparsePoint(filepath.Join(root, "keys")); err != nil {
		return nil, err
	}
	path, err := WinWrapPath(keyID)
	if err != nil {
		return nil, err
	}
	if err := ensureNotReparsePoint(path); err != nil {
		return nil, err
	}
	protected, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return dpapiUnprotect(protected, dpapiEntropy(keyID))
}

func removeWinWrapSecret(keyID string) error {
	path, err := WinWrapPath(keyID)
	if err != nil {
		return err
	}
	if err := ensureNotReparsePoint(path); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func isElevated() (bool, error) {
	proc, err := syscall.GetCurrentProcess()
	if err != nil {
		return false, err
	}
	var token syscall.Token
	if err := syscall.OpenProcessToken(proc, tokenQuery, &token); err != nil {
		return false, err
	}
	defer token.Close()

	var elevated uint32
	var retLen uint32
	r1, _, callErr := procGetTokenInformation.Call(
		uintptr(token),
		tokenElevationClass,
		uintptr(unsafe.Pointer(&elevated)),
		uintptr(unsafe.Sizeof(elevated)),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if r1 == 0 {
		return false, fmt.Errorf("GetTokenInformation: %w", callErr)
	}
	return elevated != 0, nil
}

type shellExecuteInfoW struct {
	cbSize         uint32
	fMask          uint32
	hwnd           uintptr
	lpVerb         *uint16
	lpFile         *uint16
	lpParameters   *uint16
	lpDirectory    *uint16
	nShow          int32
	hInstApp       uintptr
	lpIDList       uintptr
	lpClass        *uint16
	hkeyClass      uintptr
	dwHotKey       uint32
	hIconOrMonitor uintptr
	hProcess       syscall.Handle
}

func runElevatedSelf(ctx context.Context, args []string) (int, error) {
	exe, err := os.Executable()
	if err != nil {
		return 1, fmt.Errorf("resolve executable: %w", err)
	}
	escaped := make([]string, len(args))
	for i, a := range args {
		escaped[i] = syscall.EscapeArg(a)
	}
	verbPtr, _ := syscall.UTF16PtrFromString("runas")
	filePtr, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return 1, err
	}
	paramsPtr, err := syscall.UTF16PtrFromString(strings.Join(escaped, " "))
	if err != nil {
		return 1, err
	}

	type launchRes struct {
		proc syscall.Handle
		err  error
	}
	ch := make(chan launchRes, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		hr, _, _ := procCoInitializeEx.Call(0, coInitApartment|coInitDisableOLE1DDE)
		if int32(hr) >= 0 {
			defer func() { _, _, _ = procCoUninitialize.Call() }()
		}
		sei := shellExecuteInfoW{
			cbSize:       uint32(unsafe.Sizeof(shellExecuteInfoW{})),
			fMask:        seeMaskNoCloseProcess | seeMaskNoAsync,
			lpVerb:       verbPtr,
			lpFile:       filePtr,
			lpParameters: paramsPtr,
			nShow:        swHide,
		}
		r1, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
		if r1 == 0 {
			if errno, ok := callErr.(syscall.Errno); ok && errno == errCancelledCode {
				ch <- launchRes{err: ErrCancelled}
				return
			}
			ch <- launchRes{err: fmt.Errorf("UAC elevation failed: %w", callErr)}
			return
		}
		ch <- launchRes{proc: sei.hProcess}
	}()

	var proc syscall.Handle
	select {
	case <-ctx.Done():
		return 1, errApprovalTimedOut
	case r := <-ch:
		if r.err != nil {
			return 1, r.err
		}
		proc = r.proc
	}
	if proc == 0 {
		return 0, nil
	}
	defer syscall.CloseHandle(proc)

	for {
		event, werr := syscall.WaitForSingleObject(proc, 100)
		if werr != nil {
			return 1, fmt.Errorf("wait for elevated helper: %w", werr)
		}
		if event != waitTimeout {
			break
		}
		if ctx.Err() != nil {
			return 1, errApprovalTimedOut
		}
	}

	var exitCode uint32
	if err := syscall.GetExitCodeProcess(proc, &exitCode); err != nil {
		return 1, err
	}
	return int(exitCode), nil
}

func confirmElevatedShellReview(review CommandReview) error {
	enableHighDPI()
	body := "Approve remote privileged command?\n\n" +
		FormatReviewBody(review) +
		"\n\nNote: current shell is already elevated, so Windows skipped the UAC prompt."
	textPtr, err := syscall.UTF16PtrFromString(body)
	if err != nil {
		return err
	}
	titlePtr, _ := syscall.UTF16PtrFromString("sudo-helper approval")
	flags := uintptr(mbYesNo | mbIconWarning | mbDefButton2 | mbTopMost | mbSetForeground)
	rc, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(textPtr)), uintptr(unsafe.Pointer(titlePtr)), flags)
	if rc != idYes {
		return ErrCancelled
	}
	return nil
}

type credUIInfo struct {
	cbSize         uint32
	hwndParent     uintptr
	pszMessageText *uint16
	pszCaptionText *uint16
	hbmBanner      uintptr
}

// promptPassphraseCredUI opens the native Windows Security prompt to collect a keystore passphrase.
func promptPassphraseCredUI(title, message, keyID string) (string, error) {
	enableHighDPI()
	captionPtr, err := syscall.UTF16PtrFromString(TruncateUTF8(title, 120))
	if err != nil {
		return "", err
	}
	msgPtr, err := syscall.UTF16PtrFromString(TruncateUTF8(message, 1024))
	if err != nil {
		return "", err
	}

	inBuf := packPrefillUser(keyID)
	var inPtr uintptr
	if len(inBuf) > 0 {
		inPtr = uintptr(unsafe.Pointer(&inBuf[0]))
	}
	info := credUIInfo{
		cbSize:         uint32(unsafe.Sizeof(credUIInfo{})),
		pszMessageText: msgPtr,
		pszCaptionText: captionPtr,
	}
	var authPkg, outSize, save uint32
	var outBuf unsafe.Pointer
	rc, _, _ := procCredUIPromptForWindowsCred.Call(
		uintptr(unsafe.Pointer(&info)), 0,
		uintptr(unsafe.Pointer(&authPkg)),
		inPtr, uintptr(len(inBuf)),
		uintptr(unsafe.Pointer(&outBuf)), uintptr(unsafe.Pointer(&outSize)),
		uintptr(unsafe.Pointer(&save)),
		credUIWinGeneric,
	)
	if rc == errCancelledCode {
		return "", ErrCancelled
	}
	if rc != 0 {
		return "", fmt.Errorf("Windows Security prompt failed: error %d", rc)
	}
	defer func() {
		if outBuf != nil {
			crypto.ZeroBytes(unsafe.Slice((*byte)(outBuf), outSize))
			_, _, _ = procCoTaskMemFree.Call(uintptr(outBuf))
		}
	}()

	pass, err := unpackPassword(outBuf, outSize)
	if err != nil {
		return "", err
	}
	if pass == "" {
		return "", errors.New("passphrase must not be empty")
	}
	return pass, nil
}

func packPrefillUser(user string) []byte {
	uPtr, err := syscall.UTF16PtrFromString(user)
	if err != nil {
		return nil
	}
	ePtr, _ := syscall.UTF16PtrFromString("")
	var size uint32
	_, _, _ = procCredPackAuthBufferW.Call(0, uintptr(unsafe.Pointer(uPtr)), uintptr(unsafe.Pointer(ePtr)), 0, uintptr(unsafe.Pointer(&size)))
	if size == 0 {
		return nil
	}
	buf := make([]byte, size)
	r1, _, _ := procCredPackAuthBufferW.Call(0, uintptr(unsafe.Pointer(uPtr)), uintptr(unsafe.Pointer(ePtr)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r1 == 0 {
		return nil
	}
	return buf
}

func unpackPassword(buf unsafe.Pointer, size uint32) (string, error) {
	var uLen, dLen, pLen uint32 = 256, 256, 256
	uBuf, dBuf, pBuf := make([]uint16, uLen), make([]uint16, dLen), make([]uint16, pLen)
	call := func() (uintptr, error) {
		r1, _, err := procCredUnPackAuthBufferW.Call(
			0, uintptr(buf), uintptr(size),
			uintptr(unsafe.Pointer(&uBuf[0])), uintptr(unsafe.Pointer(&uLen)),
			uintptr(unsafe.Pointer(&dBuf[0])), uintptr(unsafe.Pointer(&dLen)),
			uintptr(unsafe.Pointer(&pBuf[0])), uintptr(unsafe.Pointer(&pLen)),
		)
		return r1, err
	}
	r1, err := call()
	if r1 == 0 {
		if errno, ok := err.(syscall.Errno); ok && errno == errInsufficientBufCode {
			uBuf, dBuf, pBuf = make([]uint16, uLen), make([]uint16, dLen), make([]uint16, pLen)
			r1, err = call()
		}
	}
	defer func() {
		for i := range pBuf {
			pBuf[i] = 0
		}
	}()
	if r1 == 0 {
		return "", fmt.Errorf("CredUnPackAuthenticationBufferW: %w", err)
	}
	return syscall.UTF16ToString(pBuf), nil
}

func enableHighDPI() {
	if procSetProcessDpiAwarenessCtx.Find() == nil {
		_, _, _ = procSetProcessDpiAwarenessCtx.Call(^uintptr(3)) // PER_MONITOR_AWARE_V2
	}
}

func wipeAndRemoveFile(path string) {
	if info, err := os.Stat(path); err == nil && info.Size() > 0 && info.Size() <= 4096 {
		_ = os.WriteFile(path, make([]byte, info.Size()), 0600)
	}
	_ = os.Remove(path)
}
