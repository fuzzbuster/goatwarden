package scrub_test

import (
	"bytes"
	"errors"
	"io"
	"math/rand"
	"strings"
	"testing"

	"github.com/goatwarden/goatwarden/internal/scrub"
)

func TestScrubberRedactsRawSecret(t *testing.T) {
	var dst bytes.Buffer
	w := scrub.NewWriter(&dst, []string{"super-secret-value"})

	input := "prefix super-secret-value suffix\n"
	n, err := w.Write([]byte(input))
	if err != nil {
		t.Fatalf("Write error: %v", err)
	}
	if n != len(input) {
		t.Fatalf("Write n = %d, want %d", n, len(input))
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}

	want := "prefix [REDACTED] suffix\n"
	if dst.String() != want {
		t.Fatalf("got %q, want %q", dst.String(), want)
	}
}

func TestScrubberMinimumLengthThreshold(t *testing.T) {
	var dst bytes.Buffer
	// "12345" (5 bytes/chars) and "密码" (6 bytes, 2 chars) must be skipped;
	// "abc123" (6 bytes/chars) must be scrubbed.
	w := scrub.NewWriter(&dst, []string{"", "a", "true", "12345", "密码", "abc123"})

	// MTIzNDU= is Base64 of "12345"; it must NOT be scrubbed because raw secret < 6.
	input := "short=12345 b64short=MTIzNDU= flag=true cjk=密码 exact6=abc123\n"
	if _, err := w.Write([]byte(input)); err != nil {
		t.Fatalf("Write error: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}

	want := "short=12345 b64short=MTIzNDU= flag=true cjk=密码 exact6=[REDACTED]\n"
	if dst.String() != want {
		t.Fatalf("got %q, want %q", dst.String(), want)
	}
}

func TestScrubberRedactsEncodedVariants(t *testing.T) {
	// Independent known-good encodings for "a?>b>? c=1":
	//   raw:           a?>b>? c=1
	//   QueryEscape:   a%3F%3Eb%3E%3F+c%3D1
	//   PathEscape:    a%3F%3Eb%3E%3F%20c=1
	//   StdEncoding:   YT8+Yj4/IGM9MQ==
	//   RawStdEncoding:YT8+Yj4/IGM9MQ
	//   URLEncoding:   YT8-Yj4_IGM9MQ==
	//   RawURLEncoding:YT8-Yj4_IGM9MQ
	const secret = "a?>b>? c=1"

	var dst bytes.Buffer
	w := scrub.NewWriter(&dst, []string{secret})

	input := "raw=a?>b>? c=1 " +
		"q=a%3F%3Eb%3E%3F+c%3D1 " +
		"p=a%3F%3Eb%3E%3F%20c=1 " +
		"b64std=YT8+Yj4/IGM9MQ== " +
		"b64rawstd=YT8+Yj4/IGM9MQ " +
		"b64url=YT8-Yj4_IGM9MQ== " +
		"b64rawurl=YT8-Yj4_IGM9MQ\n"

	if _, err := w.Write([]byte(input)); err != nil {
		t.Fatalf("Write error: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}

	want := "raw=[REDACTED] q=[REDACTED] p=[REDACTED] b64std=[REDACTED] b64rawstd=[REDACTED] b64url=[REDACTED] b64rawurl=[REDACTED]\n"
	if dst.String() != want {
		t.Fatalf("got  %q\nwant %q", dst.String(), want)
	}
}

func runWithChunks(t *testing.T, secrets []string, input []byte, chunkSizes []int) []byte {
	t.Helper()
	var dst bytes.Buffer
	w := scrub.NewWriter(&dst, secrets)

	pos := 0
	idx := 0
	for pos < len(input) {
		sz := chunkSizes[idx%len(chunkSizes)]
		idx++
		if sz == 0 {
			n, err := w.Write(nil)
			if err != nil || n != 0 {
				t.Fatalf("Write(nil) = (%d, %v), want (0, nil)", n, err)
			}
			continue
		}
		end := pos + sz
		if end > len(input) {
			end = len(input)
		}
		chunk := append([]byte(nil), input[pos:end]...)
		orig := append([]byte(nil), chunk...)
		n, err := w.Write(chunk)
		if err != nil {
			t.Fatalf("Write chunk[%d:%d] error: %v", pos, end, err)
		}
		if n != len(chunk) {
			t.Fatalf("Write chunk[%d:%d] n = %d, want %d", pos, end, n, len(chunk))
		}
		if !bytes.Equal(chunk, orig) {
			t.Fatalf("Write mutated input slice")
		}
		pos = end
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}
	return dst.Bytes()
}

func TestScrubberChunkBoundariesAndLargeStreams(t *testing.T) {
	secrets := []string{
		"a?>b>? c=1",
		"sk_live_super_secret_stripe_key",
		"token_alpha",
		"token_alpha_extended",
	}

	input := "start " +
		"a?>b>? c=1 | " +
		"a%3F%3Eb%3E%3F+c%3D1 | " +
		"a%3F%3Eb%3E%3F%20c=1 | " +
		"YT8+Yj4/IGM9MQ== | " +
		"YT8+Yj4/IGM9MQ | " +
		"YT8-Yj4_IGM9MQ== | " +
		"YT8-Yj4_IGM9MQ | " +
		"token_alpha_extended | " +
		"token_alpha_other | " +
		"sk_live_super_secret_stripe_key" +
		"sk_live_super_secret_stripe_key | " +
		"partial=sk_live_super"

	want := "start " +
		"[REDACTED] | " +
		"[REDACTED] | " +
		"[REDACTED] | " +
		"[REDACTED] | " +
		"[REDACTED] | " +
		"[REDACTED] | " +
		"[REDACTED] | " +
		"[REDACTED] | " +
		"[REDACTED]_other | " +
		"[REDACTED]" +
		"[REDACTED] | " +
		"partial=sk_live_super"

	t.Run("1-byte writes", func(t *testing.T) {
		got := string(runWithChunks(t, secrets, []byte(input), []int{1}))
		if got != want {
			t.Fatalf("1-byte chunks mismatch:\ngot  %q\nwant %q", got, want)
		}
	})

	t.Run("various small and zero chunks", func(t *testing.T) {
		for _, pattern := range [][]int{{2}, {3}, {5}, {7}, {13}, {0, 1, 0, 4, 2, 11}} {
			got := string(runWithChunks(t, secrets, []byte(input), pattern))
			if got != want {
				t.Fatalf("chunk pattern %v mismatch:\ngot  %q\nwant %q", pattern, got, want)
			}
		}
	})

	t.Run("every two-way split point", func(t *testing.T) {
		raw := []byte(input)
		for split := 0; split <= len(raw); split++ {
			var dst bytes.Buffer
			w := scrub.NewWriter(&dst, secrets)
			if _, err := w.Write(raw[:split]); err != nil {
				t.Fatalf("split=%d Write part1: %v", split, err)
			}
			if _, err := w.Write(raw[split:]); err != nil {
				t.Fatalf("split=%d Write part2: %v", split, err)
			}
			if err := w.Close(); err != nil {
				t.Fatalf("split=%d Close: %v", split, err)
			}
			if dst.String() != want {
				t.Fatalf("split=%d mismatch:\ngot  %q\nwant %q", split, dst.String(), want)
			}
		}
	})

	t.Run("deterministic random chunk splits", func(t *testing.T) {
		rng := rand.New(rand.NewSource(42))
		raw := []byte(input)
		for trial := 0; trial < 100; trial++ {
			chunks := make([]int, 0, 32)
			for i := 0; i < 32; i++ {
				chunks = append(chunks, rng.Intn(19))
			}
			got := string(runWithChunks(t, secrets, raw, chunks))
			if got != want {
				t.Fatalf("trial %d mismatch:\ngot  %q\nwant %q", trial, got, want)
			}
		}
	})

	t.Run("secret straddling 32KiB internal chunk boundary", func(t *testing.T) {
		// Place a secret right across the 32KiB boundary in a single large Write.
		prefix := strings.Repeat("x", 32*1024-7)
		suffix := strings.Repeat("y", 4096)
		largeIn := prefix + "sk_live_super_secret_stripe_key" + suffix
		largeWant := prefix + "[REDACTED]" + suffix

		var dst bytes.Buffer
		w := scrub.NewWriter(&dst, secrets)
		if _, err := w.Write([]byte(largeIn)); err != nil {
			t.Fatalf("Write large: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close large: %v", err)
		}
		if dst.String() != largeWant {
			t.Fatalf("large stream mismatch: len(got)=%d len(want)=%d", dst.Len(), len(largeWant))
		}
	})
}

func TestScrubberOverlappingAndLongestMatchEdgeCases(t *testing.T) {
	tests := []struct {
		name    string
		secrets []string
		input   string
		want    string
	}{
		{
			name:    "false longer prefix falls back to inner secret",
			secrets: []string{"abXYZ123", "bXYZ12"},
			input:   "abXYZ129",
			want:    "a[REDACTED]9",
		},
		{
			name:    "shorter shared prefix at EOF is scrubbed",
			secrets: []string{"token_alpha", "token_alpha_extended"},
			input:   "val=token_alpha",
			want:    "val=[REDACTED]",
		},
		{
			name:    "incomplete prefix at EOF is preserved intact",
			secrets: []string{"token_alpha_extended"},
			input:   "val=token_alpha_ext",
			want:    "val=token_alpha_ext",
		},
		{
			name:    "padded base64 with single trailing equals at EOF redacts raw base64 and keeps equals",
			secrets: []string{"a?>b>? c=1"},
			input:   "YT8+Yj4/IGM9MQ=",
			want:    "[REDACTED]=",
		},
		{
			name:    "self-overlapping repeated character secret",
			secrets: []string{"aaaaaa"},
			input:   "aaaaaaaaaaaa-aaaaaaaaa",
			want:    "[REDACTED][REDACTED]-[REDACTED]aaa",
		},
		{
			name:    "back to back distinct secrets",
			secrets: []string{"secret_one", "secret_two"},
			input:   "secret_onesecret_two",
			want:    "[REDACTED][REDACTED]",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Verify both single-write and 1-byte streaming produce identical exact output.
			single := string(runWithChunks(t, tc.secrets, []byte(tc.input), []int{len(tc.input) + 1}))
			if single != tc.want {
				t.Fatalf("single write got %q, want %q", single, tc.want)
			}
			byteByByte := string(runWithChunks(t, tc.secrets, []byte(tc.input), []int{1}))
			if byteByByte != tc.want {
				t.Fatalf("1-byte write got %q, want %q", byteByByte, tc.want)
			}
		})
	}
}

func TestScrubberStreamsNonMatchingOutputWithoutWaitingForClose(t *testing.T) {
	var dst bytes.Buffer
	w := scrub.NewWriter(&dst, []string{"redis://dev-secret-value-999"})

	// Non-matching output must flush immediately before Close so interactive/signal children do not deadlock.
	if _, err := w.Write([]byte("READY\n")); err != nil {
		t.Fatalf("Write READY: %v", err)
	}
	if dst.String() != "READY\n" {
		t.Fatalf("before Close got %q, want immediate flush %q", dst.String(), "READY\n")
	}

	// A genuine prefix of a secret must be held back until disambiguated.
	if _, err := w.Write([]byte("redis://dev-")); err != nil {
		t.Fatalf("Write prefix: %v", err)
	}
	if dst.String() != "READY\n" {
		t.Fatalf("partial secret prefix should remain buffered, got %q", dst.String())
	}

	// Disambiguating bytes flush the non-matching prefix immediately without waiting for Close.
	if _, err := w.Write([]byte("other\n")); err != nil {
		t.Fatalf("Write non-matching suffix: %v", err)
	}
	if dst.String() != "READY\nredis://dev-other\n" {
		t.Fatalf("after disambiguation got %q, want %q", dst.String(), "READY\nredis://dev-other\n")
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestScrubberBinaryPassthroughAndLifecycle(t *testing.T) {
	t.Run("binary bytes with NUL preserved around secret", func(t *testing.T) {
		input := []byte{0x00, 0xff, 0xfe, 's', 'e', 'c', 'r', 'e', 't', '9', 0x00, 0x01, 0x80}
		want := []byte{0x00, 0xff, 0xfe, '[', 'R', 'E', 'D', 'A', 'C', 'T', 'E', 'D', ']', 0x00, 0x01, 0x80}
		got := runWithChunks(t, []string{"secret9"}, input, []int{1})
		if !bytes.Equal(got, want) {
			t.Fatalf("binary got %x, want %x", got, want)
		}
	})

	t.Run("no eligible secrets passes through directly", func(t *testing.T) {
		var dst bytes.Buffer
		w := scrub.NewWriter(&dst, []string{"", "short"})
		if _, err := w.Write([]byte("hello short world")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if dst.String() != "hello short world" {
			t.Fatalf("got %q, want %q", dst.String(), "hello short world")
		}
	})

	t.Run("idempotent Close and Write after Close rejected", func(t *testing.T) {
		var dst bytes.Buffer
		w := scrub.NewWriter(&dst, []string{"secret-value"})
		if _, err := w.Write([]byte("sec")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("first Close: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
		if dst.String() != "sec" {
			t.Fatalf("got %q, want %q", dst.String(), "sec")
		}
		if _, err := w.Write([]byte("more")); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("Write after Close err = %v, want io.ErrClosedPipe", err)
		}
	})

	t.Run("propagates destination write errors on Write and Close", func(t *testing.T) {
		boom := errors.New("disk full")
		w1 := scrub.NewWriter(errWriter{err: boom}, []string{"secret-value"})
		if _, err := w1.Write([]byte("plain text")); !errors.Is(err, boom) {
			t.Fatalf("Write err = %v, want %v", err, boom)
		}

		w2 := scrub.NewWriter(errWriter{err: boom}, []string{"secret-value"})
		// Held in buffer during Write, flushed during Close.
		if _, err := w2.Write([]byte("secret-val")); err != nil {
			t.Fatalf("Write prefix err = %v, want nil", err)
		}
		if err := w2.Close(); !errors.Is(err, boom) {
			t.Fatalf("Close err = %v, want %v", err, boom)
		}
	})
}

type errWriter struct {
	err error
}

func (e errWriter) Write([]byte) (int, error) {
	return 0, e.err
}
