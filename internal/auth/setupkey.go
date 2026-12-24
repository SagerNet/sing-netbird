package auth

import (
	"encoding/hex"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

var ErrInvalidSetupKey = E.New("invalid setup key")

func ParseSetupKey(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) == 0 {
		return "", E.Cause(ErrInvalidSetupKey, "empty setup key")
	}
	if strings.HasPrefix(strings.ToLower(s), "urn:uuid:") {
		s = s[len("urn:uuid:"):]
	} else if len(s) == 38 && s[0] == '{' && s[37] == '}' {
		s = s[1:37]
	}
	var hexDigits string
	switch len(s) {
	case 36:
		if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
			return "", E.Cause(ErrInvalidSetupKey, "invalid UUID format")
		}
		hexDigits = s[0:8] + s[9:13] + s[14:18] + s[19:23] + s[24:36]
	case 32:
		hexDigits = s
	default:
		return "", E.Cause(ErrInvalidSetupKey, "invalid UUID length")
	}
	var rawBytes [16]byte
	if _, err := hex.Decode(rawBytes[:], []byte(hexDigits)); err != nil {
		return "", E.Cause1(ErrInvalidSetupKey, err)
	}
	if rawBytes == ([16]byte{}) {
		return "", E.Cause(ErrInvalidSetupKey, "zero UUID")
	}
	var formatted [36]byte
	hex.Encode(formatted[0:8], rawBytes[0:4])
	formatted[8] = '-'
	hex.Encode(formatted[9:13], rawBytes[4:6])
	formatted[13] = '-'
	hex.Encode(formatted[14:18], rawBytes[6:8])
	formatted[18] = '-'
	hex.Encode(formatted[19:23], rawBytes[8:10])
	formatted[23] = '-'
	hex.Encode(formatted[24:36], rawBytes[10:16])
	return string(formatted[:]), nil
}
