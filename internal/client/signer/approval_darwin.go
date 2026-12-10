package signer

import (
	"encoding/json"
	"fmt"

	"github.com/yxd0379/sudo-helper/pkg/crypto"
)

type darwinSigningInput = SigningInput
type darwinSigningRequest = ParsedSigningRequest
type darwinReview = CommandReview

func parseDarwinSigningRequest(input []byte) (*darwinSigningRequest, error) {
	return ParseSigningRequest(input)
}

func newDarwinReview(req ApprovalRequest) darwinReview {
	return NewCommandReview(req)
}

type darwinApprovalDisplay struct {
	Account string       `json:"account"`
	Reason  string       `json:"reason"`
	Review  darwinReview `json:"review"`
}

// DarwinApprovalDisplay derives all review text from the payload the native helper signs.
func DarwinApprovalDisplay(input []byte) ([]byte, error) {
	request, err := ParseSigningRequest(input)
	if err != nil {
		return nil, err
	}
	review := request.Review()
	reason := TruncateUTF8(fmt.Sprintf("approve sudo on %s: %s", review.Host, review.Command), 180)
	return json.Marshal(darwinApprovalDisplay{
		Account: request.Payload.KeyID,
		Reason:  reason,
		Review:  review,
	})
}

// SignDarwinApproval is used inside the native helper after local authentication.
func SignDarwinApproval(input []byte, wrappingSecret []byte) (string, error) {
	request, err := ParseSigningRequest(input)
	if err != nil {
		return "", err
	}
	keyPath, err := KeyPath(request.Payload.KeyID)
	if err != nil {
		return "", err
	}
	encryptedKey, err := crypto.LoadEncryptedKey(keyPath)
	if err != nil {
		return "", fmt.Errorf("load signing key %q: %w", request.Payload.KeyID, err)
	}
	return request.sign(encryptedKey, wrappingSecret)
}
