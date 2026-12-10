package signer

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/yxd0379/sudo-helper/pkg/crypto"
	"github.com/yxd0379/sudo-helper/pkg/protocol"
)

// SigningInput carries raw stdin and the exact canonical SignPayload bytes accepted by the server.
type SigningInput struct {
	Host          string `json:"host"`
	Payload       []byte `json:"payload"`
	StandardInput []byte `json:"standard_input"`
}

// ParsedSigningRequest is a validated, canonical signing request ready for human review and signing.
type ParsedSigningRequest struct {
	Host             string
	Payload          protocol.SignPayload
	CanonicalPayload []byte
	StandardInput    []byte
}

// ParseSigningRequest validates a serialized SigningInput against protocol rules and stdin digest.
func ParseSigningRequest(input []byte) (*ParsedSigningRequest, error) {
	var si SigningInput
	if err := json.Unmarshal(input, &si); err != nil {
		return nil, fmt.Errorf("decode signing request: %w", err)
	}
	if strings.TrimSpace(si.Host) == "" {
		return nil, errors.New("missing SSH host")
	}

	var payload protocol.SignPayload
	if err := json.Unmarshal(si.Payload, &payload); err != nil {
		return nil, fmt.Errorf("decode approval payload: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(payload.Nonce)
	if err != nil || len(nonce) != 32 || payload.ExpiresAt <= 0 || strings.TrimSpace(payload.ServerID) == "" {
		return nil, errors.New("invalid approval challenge")
	}
	if !isSafeKeyID(payload.KeyID) {
		return nil, errors.New("invalid key identifier")
	}
	hello := protocol.HelloReq{
		Type:        protocol.TypeHello,
		Protocol:    payload.V,
		KeyID:       payload.KeyID,
		Program:     payload.Program,
		Args:        payload.Args,
		Cwd:         payload.Cwd,
		StdinSHA256: payload.StdinSHA256,
	}
	if err := protocol.ValidateHello(&hello); err != nil {
		return nil, err
	}
	if len(si.StandardInput) > protocol.MaxStdinBytes ||
		crypto.SHA256Hex(si.StandardInput) != payload.StdinSHA256 {
		return nil, errors.New("standard input does not match the approval payload")
	}

	canonical, err := protocol.CanonicalSignBytes(payload)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonical, si.Payload) {
		return nil, errors.New("approval payload is not canonical")
	}

	return &ParsedSigningRequest{
		Host:             si.Host,
		Payload:          payload,
		CanonicalPayload: canonical,
		StandardInput:    si.StandardInput,
	}, nil
}

// Review returns the sanitized CommandReview derived from the validated payload.
func (r *ParsedSigningRequest) Review() CommandReview {
	return NewCommandReview(ApprovalRequest{
		Host:        r.Host,
		ServerID:    r.Payload.ServerID,
		KeyID:       r.Payload.KeyID,
		Program:     r.Payload.Program,
		Args:        r.Payload.Args,
		Cwd:         r.Payload.Cwd,
		StdinBytes:  r.StandardInput,
		StdinSHA256: r.Payload.StdinSHA256,
	})
}

func (r *ParsedSigningRequest) sign(encryptedKey *crypto.EncryptedKey, wrappingSecret []byte) (string, error) {
	if encryptedKey.KeyID != r.Payload.KeyID {
		return "", errors.New("keystore key ID does not match the approval")
	}
	privateKey, err := crypto.DecryptPrivateKey(encryptedKey, string(wrappingSecret))
	if err != nil {
		return "", err
	}
	defer wipePrivateKey(privateKey)
	return crypto.SignPayload(privateKey, r.CanonicalPayload)
}

func isSafeKeyID(keyID string) bool {
	return keyID != "" && keyID != "." && keyID != ".." &&
		filepath.IsLocal(keyID) && !strings.ContainsAny(keyID, `/\`)
}

// CommandReview holds sanitized, human-readable fields derived from a signing request.
type CommandReview struct {
	Command      string   `json:"command"`
	Host         string   `json:"host"`
	ServerID     string   `json:"server_id"`
	KeyID        string   `json:"key_id"`
	Cwd          string   `json:"cwd"`
	Program      string   `json:"program"`
	Args         []string `json:"args"`
	StdinBytes   int      `json:"stdin_bytes"`
	StdinPreview string   `json:"stdin_preview,omitempty"`
	StdinNote    string   `json:"stdin_note,omitempty"`
	StdinSHA256  string   `json:"stdin_sha256,omitempty"`
}

// NewCommandReview builds a sanitized CommandReview with control-character escaping
// and UTF-8-safe stdin preview truncation.
func NewCommandReview(req ApprovalRequest) CommandReview {
	review := CommandReview{
		Host:       reviewValue(req.Host),
		ServerID:   reviewValue(req.ServerID),
		KeyID:      reviewValue(req.KeyID),
		Cwd:        reviewValue(protocol.EffectiveWorkingDirectory(req.Cwd)),
		Program:    reviewCommandWord(req.Program),
		Args:       make([]string, 0, len(req.Args)),
		StdinBytes: len(req.StdinBytes),
	}
	for _, arg := range req.Args {
		review.Args = append(review.Args, reviewCommandWord(arg))
	}
	review.Command = strings.Join(append([]string{review.Program}, review.Args...), " ")
	if review.StdinBytes == 0 {
		return review
	}
	review.StdinSHA256 = req.StdinSHA256
	if !utf8.Valid(req.StdinBytes) {
		review.StdinNote = "Non-UTF-8 input"
		return review
	}

	const maxPreviewBytes = 400
	preview := req.StdinBytes
	if len(preview) > maxPreviewBytes {
		preview = preview[:maxPreviewBytes]
		for !utf8.Valid(preview) {
			preview = preview[:len(preview)-1]
		}
		review.StdinNote = fmt.Sprintf("Showing the first %d bytes", len(preview))
	}
	review.StdinPreview = string(preview)
	return review
}

// FormatReviewBody formats a sanitized CommandReview for plain-text OS approval dialogs.
func FormatReviewBody(review CommandReview) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Host:    %s (server_id: %s)\n", review.Host, review.ServerID)
	fmt.Fprintf(&b, "Key ID:  %s\n", review.KeyID)
	if review.Cwd != "" {
		fmt.Fprintf(&b, "Cwd:     %s\n", review.Cwd)
	}
	fmt.Fprintf(&b, "Command: %s", review.Command)
	if review.StdinBytes > 0 {
		sha := review.StdinSHA256
		if len(sha) > 16 {
			sha = sha[:16] + "..."
		}
		fmt.Fprintf(&b, "\nStdin:   %d bytes (sha256: %s)", review.StdinBytes, sha)
		if review.StdinNote != "" {
			fmt.Fprintf(&b, " [%s]", review.StdinNote)
		}
		if review.StdinPreview != "" {
			fmt.Fprintf(&b, "\n--- stdin preview ---\n%s", strings.TrimRight(review.StdinPreview, "\n"))
		}
	}
	return b.String()
}

// TruncateUTF8 shortens s to at most maxBytes bytes on a valid UTF-8 boundary, appending "...".
func TruncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes || maxBytes < 4 {
		return s
	}
	cut := s[:maxBytes-3]
	for !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut + "..."
}

// reviewCommandWord preserves token boundaries while keeping control and direction characters visible.
func reviewCommandWord(value string) string {
	if utf8.ValidString(value) && strings.IndexFunc(value, func(r rune) bool { return !unicode.IsPrint(r) }) < 0 {
		return protocol.FormatCommand(value, nil)
	}

	const hexDigits = "0123456789abcdef"
	var word strings.Builder
	word.WriteString("$'")
	for i := 0; i < len(value); i++ {
		b := value[i]
		switch {
		case b == '\\' || b == '\'':
			word.WriteByte('\\')
			word.WriteByte(b)
		case b >= ' ' && b <= '~':
			word.WriteByte(b)
		default:
			word.WriteString("\\x")
			word.WriteByte(hexDigits[b>>4])
			word.WriteByte(hexDigits[b&15])
		}
	}
	word.WriteByte('\'')
	return word.String()
}

func reviewValue(value string) string {
	if value == "" || strings.ContainsAny(value, "\"'\\") || strings.ContainsFunc(value, func(r rune) bool {
		return !unicode.IsPrint(r) || unicode.IsSpace(r)
	}) {
		return strconv.Quote(value)
	}
	return value
}
