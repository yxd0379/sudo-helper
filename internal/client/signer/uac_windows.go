//go:build windows

package signer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/yxd0379/sudo-helper/pkg/crypto"
)

const (
	// Non-inheritable Users RX lets non-elevated CLI detect .wrap files without reading or modifying them.
	wrapDirSDDL  = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;BU)"
	wrapFileSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"

	dpapiUIForbidden      = 0x1
	dpapiLocalMachine     = 0x4
	fileAttrReparsePt     = 0x0400
	tokenQuery            = 0x0008
	tokenElevationInfo    = 20
	seeMaskNoCloseProcess = 0x0040
	seeMaskNoAsync        = 0x0100
	coInitApartment       = 0x2 | 0x4
	waitTimeout           = 0x0102
	errCancelledCode      = 1223
	errInsufficientBuf    = 122
	credUIWinGeneric      = 0x1
	mbConfirmFlags        = 0x00000004 | 0x00000030 | 0x00000100 | 0x00010000 | 0x00040000
	idYes                 = 6
)

var (
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	crypt32  = syscall.NewLazyDLL("crypt32.dll")
	credui   = syscall.NewLazyDLL("credui.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	ole32    = syscall.NewLazyDLL("ole32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")

	procConvertStringSDToSDW       = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSecurityDescriptorDacl  = advapi32.NewProc("GetSecurityDescriptorDacl")
	procSetNamedSecurityInfoW      = advapi32.NewProc("SetNamedSecurityInfoW")
	procGetTokenInformation        = advapi32.NewProc("GetTokenInformation")
	procCryptProtectData           = crypt32.NewProc("CryptProtectData")
	procCryptUnprotectData         = crypt32.NewProc("CryptUnprotectData")
	procCredUIPromptForWindowsCred = credui.NewProc("CredUIPromptForWindowsCredentialsW")
	procCredPackAuthBufferW        = credui.NewProc("CredPackAuthenticationBufferW")
	procCredUnPackAuthBufferW      = credui.NewProc("CredUnPackAuthenticationBufferW")
	procLocalFree                  = kernel32.NewProc("LocalFree")
	procCoInitializeEx             = ole32.NewProc("CoInitializeEx")
	procCoUninitialize             = ole32.NewProc("CoUninitialize")
	procCoTaskMemFree              = ole32.NewProc("CoTaskMemFree")
	procShellExecuteExW            = shell32.NewProc("ShellExecuteExW")
	procMessageBoxW                = user32.NewProc("MessageBoxW")
	procSetProcessDpiAwarenessCtx  = user32.NewProc("SetProcessDpiAwarenessContext")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func dpapi(proc *syscall.LazyProc, in, entropy []byte, flags uintptr) ([]byte, error) {
	if len(in) == 0 {
		return nil, errors.New("empty DPAPI input")
	}
	inBlob := dataBlob{cbData: uint32(len(in)), pbData: &in[0]}
	var entBlob, outBlob dataBlob
	if len(entropy) > 0 {
		entBlob = dataBlob{cbData: uint32(len(entropy)), pbData: &entropy[0]}
	}
	r1, _, err := proc.Call(uintptr(unsafe.Pointer(&inBlob)), 0, uintptr(unsafe.Pointer(&entBlob)), 0, 0, flags, uintptr(unsafe.Pointer(&outBlob)))
	if r1 == 0 {
		return nil, fmt.Errorf("%s: %w", proc.Name, err)
	}
	defer func() {
		if outBlob.pbData != nil {
			if outBlob.cbData > 0 {
				crypto.ZeroBytes(unsafe.Slice(outBlob.pbData, outBlob.cbData))
			}
			_, _, _ = procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))
		}
	}()
	out := make([]byte, outBlob.cbData)
	copy(out, unsafe.Slice(outBlob.pbData, outBlob.cbData))
	return out, nil
}

func dpapiEntropy(keyID string) []byte { return []byte("sudo-helper-winwrap:" + keyID) }

func winWrapRootDir() (string, error) {
	pd := strings.TrimSpace(os.Getenv("ProgramData"))
	if pd == "" || !filepath.IsAbs(pd) {
		return "", errors.New("ProgramData environment variable is unset")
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
	if r1, _, callErr := procConvertStringSDToSDW.Call(uintptr(unsafe.Pointer(ptr)), 1, uintptr(unsafe.Pointer(&sd)), 0); r1 == 0 {
		return 0, nil, fmt.Errorf("parse SDDL: %w", callErr)
	}
	return sd, func() { _, _, _ = procLocalFree.Call(sd) }, nil
}

func rejectReparsePoint(path string) error {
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
	if attrs&fileAttrReparsePt != 0 {
		return fmt.Errorf("refusing symlink or reparse point: %s", path)
	}
	return nil
}

func ensureAdminDir(path string) error {
	if err := rejectReparsePoint(path); err != nil {
		return err
	}
	if err := os.MkdirAll(path, 0755); err != nil {
		return err
	}
	if err := rejectReparsePoint(path); err != nil {
		return err
	}
	sd, freeSD, err := parseSDDL(wrapDirSDDL)
	if err != nil {
		return err
	}
	defer freeSD()

	var present, defaulted int32
	var dacl uintptr
	if r1, _, callErr := procGetSecurityDescriptorDacl.Call(sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&defaulted))); r1 == 0 || present == 0 {
		return fmt.Errorf("extract DACL: %w", callErr)
	}
	namePtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	const seFileObject, daclProtected = 1, 0x00000004 | 0x80000000
	if rc, _, _ := procSetNamedSecurityInfoW.Call(uintptr(unsafe.Pointer(namePtr)), seFileObject, daclProtected, 0, 0, dacl, 0); rc != 0 {
		return fmt.Errorf("SetNamedSecurityInfoW(%s): error %d", path, rc)
	}
	return nil
}

func saveWinWrap(keyID string, secret []byte) error {
	root, err := winWrapRootDir()
	if err != nil {
		return err
	}
	for _, dir := range []string{root, filepath.Join(root, "keys")} {
		if err := ensureAdminDir(dir); err != nil {
			return err
		}
	}
	dst, err := WinWrapPath(keyID)
	if err != nil {
		return err
	}
	if err := rejectReparsePoint(dst); err != nil {
		return err
	}
	protected, err := dpapi(procCryptProtectData, secret, dpapiEntropy(keyID), dpapiUIForbidden|dpapiLocalMachine)
	if err != nil {
		return err
	}
	sd, freeSD, err := parseSDDL(wrapFileSDDL)
	if err != nil {
		return err
	}
	defer freeSD()

	tmp := dst + ".tmp"
	_ = os.Remove(tmp)
	tmpPtr, err := syscall.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	sa := syscall.SecurityAttributes{Length: uint32(unsafe.Sizeof(syscall.SecurityAttributes{})), SecurityDescriptor: sd}
	h, err := syscall.CreateFile(tmpPtr, syscall.GENERIC_WRITE, 0, &sa, syscall.CREATE_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return fmt.Errorf("create protected wrap file: %w", err)
	}
	f := os.NewFile(uintptr(h), tmp)
	_, werr := f.Write(protected)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func loadWinWrap(keyID string) ([]byte, error) {
	root, err := winWrapRootDir()
	if err != nil {
		return nil, err
	}
	path, err := WinWrapPath(keyID)
	if err != nil {
		return nil, err
	}
	for _, p := range []string{root, filepath.Join(root, "keys"), path} {
		if err := rejectReparsePoint(p); err != nil {
			return nil, err
		}
	}
	protected, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return dpapi(procCryptUnprotectData, protected, dpapiEntropy(keyID), dpapiUIForbidden)
}

func removeWinWrap(keyID string) error {
	path, err := WinWrapPath(keyID)
	if err != nil {
		return err
	}
	if err := rejectReparsePoint(path); err != nil {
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

	var elevated, retLen uint32
	if r1, _, callErr := procGetTokenInformation.Call(uintptr(token), tokenElevationInfo, uintptr(unsafe.Pointer(&elevated)), 4, uintptr(unsafe.Pointer(&retLen))); r1 == 0 {
		return false, fmt.Errorf("GetTokenInformation: %w", callErr)
	}
	return elevated != 0, nil
}

type shellExecuteInfoW struct {
	cbSize, fMask  uint32
	hwnd           uintptr
	lpVerb, lpFile *uint16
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

func runElevatedSelf(timeout time.Duration, args []string) (int, error) {
	exe, err := os.Executable()
	if err != nil {
		return 1, err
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

	type launched struct {
		proc syscall.Handle
		err  error
	}
	ch := make(chan launched, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if hr, _, _ := procCoInitializeEx.Call(0, coInitApartment); int32(hr) >= 0 {
			defer func() { _, _, _ = procCoUninitialize.Call() }()
		}
		sei := shellExecuteInfoW{
			cbSize: uint32(unsafe.Sizeof(shellExecuteInfoW{})), fMask: seeMaskNoCloseProcess | seeMaskNoAsync,
			lpVerb: verbPtr, lpFile: filePtr, lpParameters: paramsPtr,
		}
		if r1, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei))); r1 == 0 {
			if errno, ok := callErr.(syscall.Errno); ok && errno == errCancelledCode {
				ch <- launched{err: ErrCancelled}
				return
			}
			ch <- launched{err: fmt.Errorf("UAC elevation failed: %w", callErr)}
			return
		}
		ch <- launched{proc: sei.hProcess}
	}()

	deadline := time.Now().Add(timeout)
	var proc syscall.Handle
	select {
	case <-time.After(timeout):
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

	rem := time.Until(deadline)
	if rem <= 0 {
		return 1, errApprovalTimedOut
	}
	ev, err := syscall.WaitForSingleObject(proc, uint32(rem.Milliseconds()))
	if err != nil {
		return 1, err
	}
	if ev == waitTimeout {
		return 1, errApprovalTimedOut
	}
	var code uint32
	if err := syscall.GetExitCodeProcess(proc, &code); err != nil {
		return 1, err
	}
	return int(code), nil
}

func confirmElevatedShellBox(summary string) error {
	enableHighDPI()
	textPtr, err := syscall.UTF16PtrFromString("Approve remote privileged command?\n\n" + summary +
		"\nNote: current shell is already elevated, so Windows skipped the UAC prompt.")
	if err != nil {
		return err
	}
	titlePtr, _ := syscall.UTF16PtrFromString("sudo-helper approval")
	if rc, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(textPtr)), uintptr(unsafe.Pointer(titlePtr)), mbConfirmFlags); rc != idYes {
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

// promptPassphraseCredUI opens the native Windows Security prompt for a keystore passphrase.
func promptPassphraseCredUI(title, message, keyID string) (string, error) {
	enableHighDPI()
	captionPtr, err := syscall.UTF16PtrFromString(truncateUTF8(title, 120))
	if err != nil {
		return "", err
	}
	msgPtr, err := syscall.UTF16PtrFromString(truncateUTF8(message, 1024))
	if err != nil {
		return "", err
	}

	var inBuf []byte
	if uPtr, uerr := syscall.UTF16PtrFromString(keyID); uerr == nil {
		ePtr, _ := syscall.UTF16PtrFromString("")
		var sz uint32
		_, _, _ = procCredPackAuthBufferW.Call(0, uintptr(unsafe.Pointer(uPtr)), uintptr(unsafe.Pointer(ePtr)), 0, uintptr(unsafe.Pointer(&sz)))
		if sz > 0 {
			tmp := make([]byte, sz)
			if r1, _, _ := procCredPackAuthBufferW.Call(0, uintptr(unsafe.Pointer(uPtr)), uintptr(unsafe.Pointer(ePtr)), uintptr(unsafe.Pointer(&tmp[0])), uintptr(unsafe.Pointer(&sz))); r1 != 0 {
				inBuf = tmp
			}
		}
	}
	var inPtr uintptr
	if len(inBuf) > 0 {
		inPtr = uintptr(unsafe.Pointer(&inBuf[0]))
	}
	info := credUIInfo{cbSize: uint32(unsafe.Sizeof(credUIInfo{})), pszMessageText: msgPtr, pszCaptionText: captionPtr}
	var authPkg, outSize, save uint32
	var outBuf unsafe.Pointer
	rc, _, _ := procCredUIPromptForWindowsCred.Call(
		uintptr(unsafe.Pointer(&info)), 0, uintptr(unsafe.Pointer(&authPkg)),
		inPtr, uintptr(len(inBuf)),
		uintptr(unsafe.Pointer(&outBuf)), uintptr(unsafe.Pointer(&outSize)),
		uintptr(unsafe.Pointer(&save)), credUIWinGeneric,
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

	var uLen, dLen, pLen uint32 = 256, 256, 256
	uBuf, dBuf, pBuf := make([]uint16, uLen), make([]uint16, dLen), make([]uint16, pLen)
	unpack := func() (uintptr, error) {
		r1, _, err := procCredUnPackAuthBufferW.Call(
			0, uintptr(outBuf), uintptr(outSize),
			uintptr(unsafe.Pointer(&uBuf[0])), uintptr(unsafe.Pointer(&uLen)),
			uintptr(unsafe.Pointer(&dBuf[0])), uintptr(unsafe.Pointer(&dLen)),
			uintptr(unsafe.Pointer(&pBuf[0])), uintptr(unsafe.Pointer(&pLen)),
		)
		return r1, err
	}
	r1, uerr := unpack()
	if r1 == 0 {
		if errno, ok := uerr.(syscall.Errno); ok && errno == errInsufficientBuf {
			uBuf, dBuf, pBuf = make([]uint16, uLen), make([]uint16, dLen), make([]uint16, pLen)
			r1, uerr = unpack()
		}
	}
	defer func() {
		for i := range pBuf {
			pBuf[i] = 0
		}
	}()
	if r1 == 0 {
		return "", fmt.Errorf("CredUnPackAuthenticationBufferW: %w", uerr)
	}
	pass := syscall.UTF16ToString(pBuf)
	if pass == "" {
		return "", errors.New("passphrase must not be empty")
	}
	return pass, nil
}

func enableHighDPI() {
	if procSetProcessDpiAwarenessCtx.Find() == nil {
		_, _, _ = procSetProcessDpiAwarenessCtx.Call(^uintptr(3))
	}
}

func wipeAndRemoveFile(path string) {
	if info, err := os.Stat(path); err == nil && info.Size() > 0 && info.Size() <= 4096 {
		_ = os.WriteFile(path, make([]byte, info.Size()), 0600)
	}
	_ = os.Remove(path)
}
