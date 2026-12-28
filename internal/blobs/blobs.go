package blobs

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// LocalBlobStore stores attachments and local storage files atomically:
// write temp -> fsync -> atomic rename -> fsync parent directory.
type LocalBlobStore struct {
	Root    string
	Tmp     string
	Objects string
	Storage string
}

func NewLocalBlobStore(root string) (*LocalBlobStore, error) {
	s := &LocalBlobStore{
		Root:    root,
		Tmp:     filepath.Join(root, "tmp"),
		Objects: filepath.Join(root, "objects"),
		Storage: filepath.Join(root, "storage"),
	}
	for _, dir := range []string{s.Tmp, s.Objects, s.Storage} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// PathFor returns the path for a server-generated attachment storage key (e.g. "ab/att_ab...").
func (s *LocalBlobStore) PathFor(storageKey string) string {
	return filepath.Join(s.Objects, filepath.FromSlash(storageKey))
}

// StoragePathFor returns the path for a personal storage file (e.g. "storage/<owner_id>/<path>").
func (s *LocalBlobStore) StoragePathFor(storageKey string) string {
	return filepath.Join(s.Storage, filepath.FromSlash(storageKey))
}

func (s *LocalBlobStore) OpenTemp() (string, *os.File, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", nil, err
	}
	path := filepath.Join(s.Tmp, "upload-"+hex.EncodeToString(buf))
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", nil, err
	}
	return path, fh, nil
}

// StreamToTemp streams r into a synced temp file while enforcing maxBytes and computing SHA-256.
func (s *LocalBlobStore) StreamToTemp(r io.Reader, maxBytes int64) (tmpPath string, size int64, shaHex string, err error) {
	tmpPath, fh, err := s.OpenTemp()
	if err != nil {
		return "", 0, "", err
	}
	h := sha256.New()
	limited := io.LimitReader(r, maxBytes+1)
	n, copyErr := io.Copy(io.MultiWriter(fh, h), limited)
	if copyErr != nil {
		_ = fh.Close()
		s.Discard(tmpPath)
		return "", 0, "", copyErr
	}
	if n > maxBytes {
		_ = fh.Close()
		s.Discard(tmpPath)
		return "", n, "", ErrTooLarge
	}
	if err := fh.Sync(); err != nil {
		_ = fh.Close()
		s.Discard(tmpPath)
		return "", 0, "", err
	}
	if err := fh.Close(); err != nil {
		s.Discard(tmpPath)
		return "", 0, "", err
	}
	return tmpPath, n, hex.EncodeToString(h.Sum(nil)), nil
}

var ErrTooLarge = fmt.Errorf("upload exceeds size limit")

func (s *LocalBlobStore) Commit(tmpPath, storageKey string) error {
	dest := s.PathFor(storageKey)
	return commitFile(tmpPath, dest)
}

func (s *LocalBlobStore) CommitStorage(tmpPath, storageKey string) error {
	dest := s.StoragePathFor(storageKey)
	return commitFile(tmpPath, dest)
}

func (s *LocalBlobStore) DeleteAttachment(storageKey string) {
	_ = os.Remove(s.PathFor(storageKey))
}

func (s *LocalBlobStore) DeleteStorage(storageKey string) {
	_ = os.Remove(s.StoragePathFor(storageKey))
}

func (s *LocalBlobStore) Discard(tmpPath string) {
	if tmpPath != "" {
		_ = os.Remove(tmpPath)
	}
}

func commitFile(tmpPath, dest string) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	return fsyncDir(dir)
}

func fsyncDir(dir string) error {
	fh, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer fh.Close()
	return fh.Sync()
}

// SanitizeStoragePath validates and normalizes a user-supplied storage path.
func SanitizeStoragePath(raw string) (string, error) {
	clean := strings.TrimPrefix(raw, "/")
	if clean == "" || strings.HasSuffix(clean, "/") || len(clean) > 512 {
		return "", fmt.Errorf("invalid storage path")
	}
	parts := strings.Split(clean, "/")
	out := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsRune(seg, '\\') {
			return "", fmt.Errorf("invalid storage path segment")
		}
		for _, r := range seg {
			if r < 32 {
				return "", fmt.Errorf("control characters not allowed in path")
			}
		}
		out = append(out, seg)
	}
	return strings.Join(out, "/"), nil
}
