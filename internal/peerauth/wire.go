package peerauth

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"math"
	"strconv"
	"time"

	"google.golang.org/grpc/metadata"
)

const (
	MetadataToken     = "x-netbird-auth-token-bin"
	MetadataTimestamp = "x-netbird-auth-ts"
	MetadataHostname  = "x-netbird-auth-host"
	MetadataSignature = "x-netbird-auth-sig-bin"

	extTypeProof  byte = 1
	sizeExtHeader      = 1 + 2
	sizeTimestamp      = 8
)

func MarshalRelayExtension(proof Proof) ([]byte, error) {
	valueLen := sizeTimestamp + len(proof.Signature) + len(proof.Hostname)
	if len(proof.Signature) != ed25519.SignatureSize || valueLen > math.MaxUint16 {
		return nil, ErrMalformedExtension
	}
	data := make([]byte, 0, sizeExtHeader+valueLen)
	data = append(data, extTypeProof)
	data = binary.BigEndian.AppendUint16(data, uint16(valueLen))
	data = binary.BigEndian.AppendUint64(data, uint64(proof.Timestamp.Unix()))
	data = append(data, proof.Signature...)
	return append(data, proof.Hostname...), nil
}

func UnmarshalRelayExtension(ext []byte) (Proof, error) {
	for len(ext) > 0 {
		if len(ext) < sizeExtHeader {
			return Proof{}, ErrMalformedExtension
		}
		typ := ext[0]
		n := int(binary.BigEndian.Uint16(ext[1:sizeExtHeader]))
		if len(ext) < sizeExtHeader+n {
			return Proof{}, ErrMalformedExtension
		}
		value := ext[sizeExtHeader : sizeExtHeader+n]
		ext = ext[sizeExtHeader+n:]
		if typ != extTypeProof {
			continue
		}
		if n < sizeTimestamp+ed25519.SignatureSize {
			return Proof{}, ErrMalformedExtension
		}
		return Proof{
			Timestamp: time.Unix(int64(binary.BigEndian.Uint64(value)), 0),
			Signature: append([]byte(nil), value[sizeTimestamp:sizeTimestamp+ed25519.SignatureSize]...),
			Hostname:  string(value[sizeTimestamp+ed25519.SignatureSize:]),
		}, nil
	}
	return Proof{}, ErrNoProof
}

func MetadataPairs(token []byte, proof Proof) []string {
	return []string{
		MetadataToken, string(token),
		MetadataTimestamp, strconv.FormatInt(proof.Timestamp.Unix(), 10),
		MetadataHostname, proof.Hostname,
		MetadataSignature, string(proof.Signature),
	}
}

func AttachMetadata(ctx context.Context, token []byte, proof Proof) context.Context {
	return metadata.AppendToOutgoingContext(ctx, MetadataPairs(token, proof)...)
}

func FromMetadata(md metadata.MD) ([]byte, Proof, error) {
	token := firstMetadata(md, MetadataToken)
	ts := firstMetadata(md, MetadataTimestamp)
	host := firstMetadata(md, MetadataHostname)
	sig := firstMetadata(md, MetadataSignature)
	if token == "" && ts == "" && host == "" && sig == "" {
		return nil, Proof{}, ErrMissingCredentials
	}
	if token == "" || ts == "" || host == "" || sig == "" {
		return nil, Proof{}, ErrMalformedCredentials
	}
	unix, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return nil, Proof{}, ErrMalformedCredentials
	}
	return []byte(token), Proof{
		Timestamp: time.Unix(unix, 0),
		Hostname:  host,
		Signature: []byte(sig),
	}, nil
}

func firstMetadata(md metadata.MD, key string) string {
	if values := md.Get(key); len(values) > 0 {
		return values[0]
	}
	return ""
}
