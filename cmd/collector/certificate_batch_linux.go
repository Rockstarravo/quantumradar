//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/discovery/host"
)

const certificateBatchSize = 32

// Each worker serves only certificate candidates from one authorized scan.
// A fixed frame count bounds how long state can survive within a worker.
func serveCertificateBatch(input io.Reader, output io.Writer) int {
	if !restrictWorker() {
		return parserUnavailable
	}
	return serveFrames(input, output)
}

// serveFrames answers up to certificateBatchSize length-prefixed
// certificate frames, each with a status byte and a length-prefixed reply.
func serveFrames(input io.Reader, output io.Writer) int {
	for range certificateBatchSize {
		var request [4]byte
		if _, err := io.ReadFull(input, request[:]); err != nil {
			if err == io.EOF {
				return parserOK
			}
			return parserUnavailable
		}
		size := binary.BigEndian.Uint32(request[:])
		if size > host.MaxCertificateInput {
			return parserUnavailable
		}
		inputFrame := &io.LimitedReader{R: input, N: int64(size)}
		var reply parserReply
		code := parseCandidate("certificate", inputFrame, &reply)
		if inputFrame.N != 0 || code == parserUnavailable {
			return parserUnavailable
		}
		var header [5]byte
		header[0] = byte(code)                                             //nolint:gosec // parser codes are small constants.
		binary.BigEndian.PutUint32(header[1:], uint32(reply.buffer.Len())) //nolint:gosec // replies are bounded by MaxCertificateInput.
		if _, err := output.Write(header[:]); err != nil {
			return parserUnavailable
		}
		if _, err := reply.buffer.WriteTo(output); err != nil {
			return parserUnavailable
		}
	}
	return parserOK
}

type certificateBatch struct {
	executable string
	command    *exec.Cmd
	requests   *os.File
	replies    *os.File
	remaining  int
}

func (b *certificateBatch) start() error {
	in, requests, err := os.Pipe()
	if err != nil {
		return err
	}
	defer in.Close()
	replies, out, err := os.Pipe()
	if err != nil {
		requests.Close()
		return err
	}
	defer out.Close()
	cmd := exec.Command(b.executable, "--internal-certificate-batch") //nolint:gosec,noctx // re-executes this collector binary, no shell; close() ends it.
	cmd.Env = []string{"GOMAXPROCS=2", "GOMEMLIMIT=32MiB"}
	cmd.Stdin, cmd.Stdout = in, out
	if err := cmd.Start(); err != nil {
		requests.Close()
		replies.Close()
		return err
	}
	b.command, b.requests, b.replies = cmd, requests, replies
	b.remaining = certificateBatchSize
	return nil
}

func (b *certificateBatch) close() {
	if b.command == nil {
		return
	}
	b.requests.Close()
	b.replies.Close()
	_ = b.command.Process.Kill()
	_ = b.command.Wait()
	b.command, b.requests, b.replies = nil, nil, nil
	b.remaining = 0
}

func (b *certificateBatch) parse(ctx context.Context, data []byte, facts *[]host.CertificateMetadata) int {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	code := b.parseOnce(ctx, data, facts)
	if code == parserUnavailable && ctx.Err() == nil {
		// The failed worker was closed. Never reuse a partial reply.
		*facts = nil
		code = b.parseOnce(ctx, data, facts)
	}
	return code
}

func (b *certificateBatch) parseOnce(ctx context.Context, data []byte, facts *[]host.CertificateMetadata) int {
	if ctx.Err() != nil || (b.command == nil && b.start() != nil) {
		return parserUnavailable
	}
	deadline := time.Now().Add(5 * time.Second)
	if contextual, ok := ctx.Deadline(); ok && contextual.Before(deadline) {
		deadline = contextual
	}
	command := b.command
	stop := context.AfterFunc(ctx, func() { _ = command.Process.Kill() })
	defer stop()
	if b.requests.SetWriteDeadline(deadline) != nil || b.replies.SetReadDeadline(deadline) != nil {
		b.close()
		return parserUnavailable
	}
	code := b.exchange(data, facts)
	b.remaining--
	if code == parserUnavailable || b.remaining == 0 {
		b.close()
	}
	return code
}

func (b *certificateBatch) exchange(data []byte, facts *[]host.CertificateMetadata) int {
	var request [4]byte
	binary.BigEndian.PutUint32(request[:], uint32(len(data))) //nolint:gosec // callers pass at most MaxCertificateInput bytes.
	if _, err := b.requests.Write(request[:]); err != nil {
		return parserUnavailable
	}
	if _, err := b.requests.Write(data); err != nil {
		return parserUnavailable
	}
	var header [5]byte
	if _, err := io.ReadFull(b.replies, header[:]); err != nil {
		return parserUnavailable
	}
	code, size := int(header[0]), binary.BigEndian.Uint32(header[1:])
	if code != parserOK {
		if size == 0 && (code == parserMalformed || code == parserOversize || code == parserReadFailed) {
			return code
		}
		return parserUnavailable
	}
	if size == 0 || size > maxParserReply {
		return parserUnavailable
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(b.replies, payload); err != nil {
		return parserUnavailable
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if decoder.Decode(facts) != nil || decoder.Decode(new(any)) != io.EOF {
		return parserUnavailable
	}
	return parserOK
}
