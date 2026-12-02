//go:build bench

// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package ciphersuite

import (
	"crypto/sha256"
	"fmt"
	"runtime"
	"sync"
	"testing"

	"github.com/pion/dtls/v3/pkg/protocol"
	"github.com/pion/dtls/v3/pkg/protocol/recordlayer"
)

// BenchmarkGCMFirstDecryptAfterGC models a server with many DTLS connections:
// after a GC, every connection decrypts one record, all in parallel. One op is
// one such round over all connections; the GC itself is not timed.
func BenchmarkGCMFirstDecryptAfterGC(b *testing.B) {
	for _, conns := range []int{1000, 10000} {
		b.Run(fmt.Sprintf("conns=%d", conns), func(b *testing.B) {
			benchmarkFirstDecryptAfterGC(b, conns)
		})
	}
}

func benchmarkFirstDecryptAfterGC(b *testing.B, conns int) {
	b.Helper()

	h := sha256.Sum256([]byte("benchmark-key"))
	key, iv := h[:16], h[16:20]

	hdr := recordlayer.Header{
		ContentType:    protocol.ContentTypeApplicationData,
		Version:        protocol.Version1_2,
		Epoch:          1,
		SequenceNumber: 1,
	}
	headerRaw, err := hdr.Marshal()
	if err != nil {
		b.Fatal(err)
	}
	raw := append(headerRaw, make([]byte, 100)...) //nolint:gocritic

	ciphers := make([]*GCM, conns)
	records := make([][]byte, conns)
	for i := range ciphers {
		if ciphers[i], err = NewGCM(key, iv, key, iv); err != nil {
			b.Fatal(err)
		}
		in := append([]byte(nil), raw...)
		if records[i], err = ciphers[i].Encrypt(&recordlayer.RecordLayer{Header: hdr}, in); err != nil {
			b.Fatal(err)
		}
	}

	workers := runtime.GOMAXPROCS(0)
	bufs := make([][]byte, conns)
	for i := range bufs {
		bufs[i] = make([]byte, len(records[i]))
	}

	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		b.StopTimer()
		runtime.GC()
		for i := range bufs {
			copy(bufs[i], records[i])
		}
		b.StartTimer()

		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for i := w; i < conns; i += workers {
					if _, err := ciphers[i].Decrypt(recordlayer.Header{}, bufs[i]); err != nil {
						b.Error(err)

						return
					}
				}
			}(w)
		}
		wg.Wait()
	}
}
