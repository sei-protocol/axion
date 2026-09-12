// Package main exposes a minimal read-only PebbleDB surface over cgo.
//
// Ownership model (mirrors sei-chain/sei-wasmvm/libwasmvm): every buffer that
// crosses the boundary is allocated by the side that fills it and released by
// the side that allocated it. Go returns values via C.malloc and Rust must call
// seth_pebble_free on them; Rust-owned key slices are only borrowed for the
// duration of a call.
package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"errors"
	"fmt"
	"io"
	"sync"
	"unsafe"

	"github.com/cockroachdb/pebble/v2"
	"github.com/cockroachdb/pebble/v2/vfs"
)

// quietLogger drops pebble's WAL-replay chatter; errors still surface through return values.
type quietLogger struct{}

func (quietLogger) Infof(string, ...interface{})  {}
func (quietLogger) Errorf(string, ...interface{}) {}
func (quietLogger) Fatalf(format string, args ...interface{}) {
	panic(fmt.Sprintf(format, args...))
}

var (
	mu      sync.Mutex
	handles        = map[uint64]*pebble.DB{}
	nextID  uint64 = 1
	lastErr        = map[uint64]string{}
)

// nolockFS wraps vfs.Default so a snapshot directory that a live seid still
// holds a LOCK on can be opened read-only. Callers must only point this at
// directories that are no longer written to (sealed snapshots or copies).
type nolockFS struct{ vfs.FS }

type noopCloser struct{}

func (noopCloser) Close() error { return nil }

func (nolockFS) Lock(string) (io.Closer, error) { return noopCloser{}, nil }

func setErr(h uint64, err error) {
	mu.Lock()
	defer mu.Unlock()
	lastErr[h] = err.Error()
}

// seth_pebble_open opens dir read-only. Returns a handle > 0, or 0 on error;
// the error text is retrievable via seth_pebble_last_error(0).
//
//export seth_pebble_open
func seth_pebble_open(dir *C.char, ignoreLock C.int) C.uint64_t {
	opts := &pebble.Options{ReadOnly: true, Logger: quietLogger{}}
	if ignoreLock != 0 {
		opts.FS = nolockFS{vfs.Default}
	}
	db, err := pebble.Open(C.GoString(dir), opts)
	if err != nil {
		setErr(0, err)
		return 0
	}
	mu.Lock()
	defer mu.Unlock()
	id := nextID
	nextID++
	handles[id] = db
	return C.uint64_t(id)
}

//export seth_pebble_close
func seth_pebble_close(h C.uint64_t) {
	mu.Lock()
	db := handles[uint64(h)]
	delete(handles, uint64(h))
	delete(lastErr, uint64(h))
	mu.Unlock()
	if db != nil {
		_ = db.Close()
	}
}

// seth_pebble_get looks up key. Return codes: 1 found (out/outLen set, caller
// frees with seth_pebble_free), 0 not found, -1 error (see last_error).
//
//export seth_pebble_get
func seth_pebble_get(h C.uint64_t, key *C.uint8_t, keyLen C.size_t, out **C.uint8_t, outLen *C.size_t) C.int {
	mu.Lock()
	db := handles[uint64(h)]
	mu.Unlock()
	if db == nil {
		setErr(uint64(h), errors.New("invalid pebble handle"))
		return -1
	}
	k := C.GoBytes(unsafe.Pointer(key), C.int(keyLen))
	val, closer, err := db.Get(k)
	if errors.Is(err, pebble.ErrNotFound) {
		return 0
	}
	if err != nil {
		setErr(uint64(h), err)
		return -1
	}
	defer closer.Close()
	n := len(val)
	buf := C.malloc(C.size_t(n + 1))
	if n > 0 {
		copy(unsafe.Slice((*byte)(buf), n), val)
	}
	*out = (*C.uint8_t)(buf)
	*outLen = C.size_t(n)
	return 1
}

//export seth_pebble_free
func seth_pebble_free(p *C.uint8_t) {
	C.free(unsafe.Pointer(p))
}

// seth_pebble_last_error returns a malloc'd NUL-terminated string (free with
// seth_pebble_free) or NULL if no error is recorded for the handle.
//
//export seth_pebble_last_error
func seth_pebble_last_error(h C.uint64_t) *C.char {
	mu.Lock()
	defer mu.Unlock()
	s, ok := lastErr[uint64(h)]
	if !ok {
		return nil
	}
	return C.CString(s)
}

func main() {}
