package scrub

import (
	"encoding/base64"
	"io"
	"net/url"
	"unicode/utf8"
)

// Redacted is the replacement token emitted for any matched secret value or encoded variant.
const Redacted = "[REDACTED]"

// MinSecretLength is the minimum secret length (in bytes and UTF-8 runes) eligible for scrubbing.
const MinSecretLength = 6

const maxProcessChunk = 32 * 1024

var redactedBytes = []byte(Redacted)

type trieEdge struct {
	b    byte
	next int32
}

type trieNode struct {
	edges []trieEdge
	isEnd bool
}

type patternTrie struct {
	rootNext [256]int32
	nodes    []trieNode
}

func newPatternTrie() *patternTrie {
	t := &patternTrie{
		nodes: make([]trieNode, 1),
	}
	for i := range t.rootNext {
		t.rootNext[i] = -1
	}
	return t
}

func (t *patternTrie) insert(pat string) {
	if len(pat) == 0 {
		return
	}
	node := int32(0)
	for i := 0; i < len(pat); i++ {
		b := pat[i]
		child := t.next(node, b)
		if child < 0 {
			child = int32(len(t.nodes))
			t.nodes = append(t.nodes, trieNode{})
			t.nodes[node].edges = append(t.nodes[node].edges, trieEdge{b: b, next: child})
			if node == 0 {
				t.rootNext[b] = child
			}
		}
		node = child
	}
	t.nodes[node].isEnd = true
}

func (t *patternTrie) next(node int32, b byte) int32 {
	if node == 0 {
		return t.rootNext[b]
	}
	for _, e := range t.nodes[node].edges {
		if e.b == b {
			return e.next
		}
	}
	return -1
}

type writer struct {
	dst    io.Writer
	trie   *patternTrie
	buf    []byte
	out    []byte
	closed bool
}

// NewWriter wraps dst in a streaming io.WriteCloser that replaces registered secrets
// with Redacted. Close must be called to flush any remaining buffered tail.
func NewWriter(dst io.Writer, secrets []string) io.WriteCloser {
	trie := buildTrie(secrets)
	return &writer{
		dst:  dst,
		trie: trie,
	}
}

func buildTrie(secrets []string) *patternTrie {
	var t *patternTrie
	seen := make(map[string]struct{})
	add := func(pat string) {
		if len(pat) == 0 {
			return
		}
		if _, exists := seen[pat]; exists {
			return
		}
		seen[pat] = struct{}{}
		if t == nil {
			t = newPatternTrie()
		}
		t.insert(pat)
	}

	for _, s := range secrets {
		if len(s) < MinSecretLength || utf8.RuneCountInString(s) < MinSecretLength {
			continue
		}
		rawBytes := []byte(s)
		add(s)
		add(url.QueryEscape(s))
		add(url.PathEscape(s))
		add(base64.StdEncoding.EncodeToString(rawBytes))
		add(base64.RawStdEncoding.EncodeToString(rawBytes))
		add(base64.URLEncoding.EncodeToString(rawBytes))
		add(base64.RawURLEncoding.EncodeToString(rawBytes))
	}
	return t
}

func (w *writer) Write(p []byte) (int, error) {
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	if len(p) == 0 {
		return 0, nil
	}
	if w.trie == nil {
		return w.dst.Write(p)
	}

	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > maxProcessChunk {
			n = maxProcessChunk
		}
		w.buf = append(w.buf, p[:n]...)
		if err := w.process(false); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (w *writer) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	if w.trie == nil {
		return nil
	}
	return w.process(true)
}

func (w *writer) process(eof bool) error {
	w.out = w.out[:0]
	pos := 0
	buf := w.buf
	n := len(buf)

	for pos < n {
		// Fast path: skip bytes that cannot start any registered pattern.
		if w.trie.rootNext[buf[pos]] < 0 {
			start := pos
			pos++
			for pos < n && w.trie.rootNext[buf[pos]] < 0 {
				pos++
			}
			w.out = append(w.out, buf[start:pos]...)
			continue
		}

		node := int32(0)
		lastMatchLen := 0
		i := pos
		for i < n {
			child := w.trie.next(node, buf[i])
			if child < 0 {
				break
			}
			node = child
			i++
			if w.trie.nodes[node].isEnd {
				lastMatchLen = i - pos
				if len(w.trie.nodes[node].edges) == 0 {
					break
				}
			}
		}

		// If we reached the end of buffered input while still on a valid extendable prefix,
		// wait for more bytes (unless we are flushing at EOF).
		if !eof && i == n && len(w.trie.nodes[node].edges) > 0 {
			break
		}

		if lastMatchLen > 0 {
			w.out = append(w.out, redactedBytes...)
			pos += lastMatchLen
		} else {
			w.out = append(w.out, buf[pos])
			pos++
		}
	}

	// Compact remaining undecided suffix to the front of w.buf so capacity stays bounded.
	rem := n - pos
	if rem > 0 {
		copy(w.buf[:rem], buf[pos:])
	}
	w.buf = w.buf[:rem]

	if len(w.out) > 0 {
		written, err := w.dst.Write(w.out)
		if err != nil {
			return err
		}
		if written != len(w.out) {
			return io.ErrShortWrite
		}
	}
	return nil
}
