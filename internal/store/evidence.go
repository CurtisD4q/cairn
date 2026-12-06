package store

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// MaxEvidence is the most output kept for one run. Past it the run goes
// on and the file says where it stopped.
const MaxEvidence = 100 << 20

// Evidence is the saved output of one run. It is written as the run goes,
// in the case's evidence folder, private to the user; Close gives the
// file its name and returns its hash for the log, so the log vouches for
// the file. Callers never see where it is kept until then.
type Evidence struct {
	mu    sync.Mutex // stdout and stderr write at once
	f     *os.File
	h     hash.Hash
	n     int64
	full  bool
	final string
}

func (s *Store) evidenceDir(name string) string { return s.Path(name) + ".evidence" }

// Evidence starts the saved output for a run of a case.
func (s *Store) Evidence(name, run string) (*Evidence, error) {
	name, err := CleanName(name)
	if err != nil {
		return nil, err
	}
	if !runRE.MatchString(run) {
		return nil, fmt.Errorf("not a run id: %q", run)
	}
	dir := s.evidenceDir(name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	final := filepath.Join(dir, run+".out")
	// O_EXCL: never write through a file or link someone left there.
	f, err := os.OpenFile(final+".part", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	return &Evidence{f: f, h: sha256.New(), final: final}, nil
}

// Write keeps p. It never fails the run it is recording: once the limit
// is reached, or the disk refuses, the rest is dropped and Close says so.
func (e *Evidence) Write(p []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.full {
		return len(p), nil
	}
	keep := p
	if e.n+int64(len(keep)) > MaxEvidence {
		keep = keep[:MaxEvidence-e.n]
		e.full = true
	}
	if n, err := e.f.Write(keep); err != nil {
		keep, e.full = keep[:n], true
	}
	e.h.Write(keep)
	e.n += int64(len(keep))
	if e.full {
		note := []byte("\n[cairn: the output past this point was not kept]\n")
		if _, err := e.f.Write(note); err == nil {
			e.h.Write(note)
		}
	}
	return len(p), nil
}

// Close finishes the file and returns its path and SHA-256. A run that
// printed nothing leaves no file.
func (e *Evidence) Close() (path, sum string, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	part := e.final + ".part"
	if e.n == 0 {
		e.f.Close()
		os.Remove(part)
		return "", "", nil
	}
	if err := e.f.Sync(); err != nil {
		e.f.Close()
		return "", "", err
	}
	if err := e.f.Close(); err != nil {
		return "", "", err
	}
	if err := os.Rename(part, e.final); err != nil {
		return "", "", err
	}
	return e.final, hex.EncodeToString(e.h.Sum(nil)), nil
}

// VerifyEvidence checks every saved output of a case against the hash
// its log line holds. It returns how many were checked, and one line for
// each that is missing or no longer matches.
func (s *Store) VerifyEvidence(name string) (checked int, bad []string, err error) {
	es, err := s.Entries(name)
	if err != nil {
		return 0, nil, err
	}
	dir := s.evidenceDir(name)
	for _, e := range es {
		if e.SHA256 == "" || e.Output == "" || e.Output != filepath.Base(e.Output) {
			continue
		}
		checked++
		ok, err := checkEvidence(filepath.Join(dir, e.Output), e.SHA256)
		switch {
		case err != nil:
			bad = append(bad, e.Output+" is missing or cannot be read")
		case !ok:
			bad = append(bad, e.Output+" has been changed since it was written")
		}
	}
	return checked, bad, nil
}

// checkEvidence reports whether a saved output still has the hash the log
// holds for it. The file is hashed as it is read, not held in memory.
func checkEvidence(path, sum string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	return hex.EncodeToString(h.Sum(nil)) == sum, nil
}
