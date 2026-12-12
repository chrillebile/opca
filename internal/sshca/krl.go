package sshca

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	krlMagic         uint64 = 0x5353484b524c0a00 // "SSHKRL\n\0"
	krlFormatVersion uint32 = 1

	krlSectionCertificates   byte = 1
	krlSectionCertSerialList byte = 0x20
)

// KRLParams configures encoding of an OpenSSH Key Revocation List (PROTOCOL.krl v1).
type KRLParams struct {
	CAPublicKey    ssh.PublicKey
	Version        uint64
	GeneratedAt    time.Time
	Comment        string
	RevokedSerials []uint64
}

// EncodeKRL builds a binary OpenSSH KRL (format v1) revoking the specified certificate serials
// issued by CAPublicKey.
func EncodeKRL(params KRLParams) ([]byte, error) {
	if params.CAPublicKey == nil {
		return nil, fmt.Errorf("CA public key is required to encode KRL")
	}
	version := params.Version
	if version == 0 {
		version = 1
	}
	generatedAt := params.GeneratedAt
	if generatedAt.IsZero() {
		generatedAt = time.Now().UTC()
	}

	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, krlMagic)
	_ = binary.Write(&buf, binary.BigEndian, krlFormatVersion)
	_ = binary.Write(&buf, binary.BigEndian, version)
	_ = binary.Write(&buf, binary.BigEndian, uint64(generatedAt.Unix()))
	_ = binary.Write(&buf, binary.BigEndian, uint64(0)) // flags
	writeSSHString(&buf, nil)                           // reserved
	writeSSHString(&buf, []byte(params.Comment))

	if len(params.RevokedSerials) > 0 {
		serials := dedupSortedUint64(params.RevokedSerials)

		var serialList bytes.Buffer
		for _, s := range serials {
			_ = binary.Write(&serialList, binary.BigEndian, s)
		}

		var certSection bytes.Buffer
		writeSSHString(&certSection, params.CAPublicKey.Marshal())
		writeSSHString(&certSection, nil) // reserved
		certSection.WriteByte(krlSectionCertSerialList)
		writeSSHString(&certSection, serialList.Bytes())

		buf.WriteByte(krlSectionCertificates)
		writeSSHString(&buf, certSection.Bytes())
	}

	return buf.Bytes(), nil
}

func writeSSHString(buf *bytes.Buffer, b []byte) {
	_ = binary.Write(buf, binary.BigEndian, uint32(len(b)))
	if len(b) > 0 {
		buf.Write(b)
	}
}

func dedupSortedUint64(in []uint64) []uint64 {
	cp := slices.Clone(in)
	slices.Sort(cp)
	return slices.Compact(cp)
}
