package replicate

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"interoffice/internal/config"
	"interoffice/internal/db"
)

const (
	LatestFile = "LATEST.json"
	LeaseFile  = "LEASE.json"
	BaseFile   = "replica-base.json"
)

var ErrReplicaDiverged = errors.New("replica moved on since this local database last matched it")

type Manifest struct {
	Snapshot   string  `json:"snapshot"`
	SHA256     string  `json:"sha256"`
	Size       int64   `json:"size"`
	CreatedAt  float64 `json:"created_at"`
	Instance   string  `json:"instance"`
	Generation int64   `json:"generation"`
}

type Lease struct {
	Instance  string  `json:"instance"`
	Heartbeat float64 `json:"heartbeat"`
	Released  bool    `json:"released"`
	Snapshot  string  `json:"snapshot,omitempty"`
}

type BaseRecord struct {
	Snapshot string `json:"snapshot,omitempty"`
	Pending  string `json:"pending,omitempty"`
}

// DirStore stores snapshots and blobs in a local directory (e.g. backup drive or synced folder).
type DirStore struct {
	Root string
}

func NewDirStore(root string) *DirStore {
	return &DirStore{Root: root}
}

func (s *DirStore) PutBytes(dest string, data []byte) error {
	target := filepath.Join(s.Root, filepath.FromSlash(dest))
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	tmp := target + ".tmp-" + randHex(4)
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, target)
}

func (s *DirStore) PutFile(src, dest string) error {
	target := filepath.Join(s.Root, filepath.FromSlash(dest))
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	tmp := target + ".tmp-" + randHex(4)
	if err := copyFile(src, tmp); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, target)
}

func (s *DirStore) Get(remote, local string) (bool, error) {
	src := filepath.Join(s.Root, filepath.FromSlash(remote))
	if _, err := os.Stat(src); os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(local), 0o700); err != nil {
		return false, err
	}
	if err := copyFile(src, local); err != nil {
		return false, err
	}
	return true, nil
}

func (s *DirStore) List(prefix string) ([]string, error) {
	base := filepath.Join(s.Root, filepath.FromSlash(prefix))
	if _, err := os.Stat(base); os.IsNotExist(err) {
		return nil, nil
	}
	var out []string
	err := filepath.Walk(base, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || strings.Contains(info.Name(), ".tmp-") {
			return nil
		}
		rel, err := filepath.Rel(s.Root, p)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	sort.Strings(out)
	return out, err
}

func (s *DirStore) Delete(paths []string) {
	for _, p := range paths {
		_ = os.Remove(filepath.Join(s.Root, filepath.FromSlash(p)))
	}
}

func readJSON[T any](store *DirStore, remote string) (*T, error) {
	src := filepath.Join(store.Root, filepath.FromSlash(remote))
	data, err := os.ReadFile(src)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var v T
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func writeBase(dataDir, snapshot, pending string) error {
	data, _ := json.Marshal(BaseRecord{Snapshot: snapshot, Pending: pending})
	tmp := filepath.Join(dataDir, BaseFile+".tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dataDir, BaseFile))
}

func CheckBase(store *DirStore, dataDir string) error {
	dbPath := filepath.Join(dataDir, config.DBName)
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		return nil
	}
	latest, err := readJSON[Manifest](store, LatestFile)
	if err != nil || latest == nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(dataDir, BaseFile))
	if err != nil {
		return nil
	}
	var rec BaseRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil
	}
	if latest.Snapshot != rec.Snapshot && latest.Snapshot != rec.Pending {
		return fmt.Errorf("%w: replica is at %s (instance %s), local matched %s",
			ErrReplicaDiverged, latest.Snapshot, latest.Instance, rec.Snapshot)
	}
	return nil
}

// Restore restores board.db and local attachments from LATEST.json into an empty dataDir.
func Restore(store *DirStore, dataDir string) (*Manifest, error) {
	dbPath := filepath.Join(dataDir, config.DBName)
	if _, err := os.Stat(dbPath); err == nil {
		return nil, fmt.Errorf("%s exists; refusing to overwrite with restore", dbPath)
	}
	latest, err := readJSON[Manifest](store, LatestFile)
	if err != nil || latest == nil {
		return nil, err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	tmp := filepath.Join(dataDir, config.DBName+".restoring")
	_ = os.Remove(tmp)
	ok, err := store.Get(latest.Snapshot, tmp)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("LATEST names %s, which is missing", latest.Snapshot)
	}
	sum, err := fileSHA256(tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	if sum != latest.SHA256 {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("snapshot checksum mismatch")
	}
	conn, err := db.OpenSingle(tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	var integrity string
	if err := conn.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		_ = conn.Close()
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("snapshot failed integrity_check: %s %v", integrity, err)
	}
	keys, err := queryStorageKeys(conn)
	_ = conn.Close()
	if err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	objectsDir := filepath.Join(dataDir, "blobs", "objects")
	for _, key := range keys {
		dest := filepath.Join(objectsDir, filepath.FromSlash(key))
		if ok, err := store.Get("blobs/"+key, dest); err != nil || !ok {
			log.Printf("warning: attachment %s missing from replica", key)
		}
	}
	if err := os.Rename(tmp, dbPath); err != nil {
		return nil, err
	}
	_ = writeBase(dataDir, latest.Snapshot, "")
	return latest, nil
}

func queryStorageKeys(conn *sql.DB) ([]string, error) {
	rows, err := conn.Query("SELECT storage_key FROM attachments WHERE state = 'ready'")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

type Status struct {
	Instance        string   `json:"instance"`
	LastPushAt      *float64 `json:"last_push_at"`
	LastPushSeconds *float64 `json:"last_push_seconds"`
	LastSnapshot    string   `json:"last_snapshot,omitempty"`
	LastError       string   `json:"last_error,omitempty"`
	Pushes          int      `json:"pushes"`
	Fenced          bool     `json:"fenced"`
}

type Replicator struct {
	store     *DirStore
	dataDir   string
	database  *db.Database
	interval  time.Duration
	keep      int
	heartbeat time.Duration
	instance  string

	mu            sync.Mutex
	pushedGen     int64
	hasPushed     bool
	uploadedBlobs map[string]bool
	lastHeartbeat time.Time
	fenced        bool
	status        Status

	stopCh chan struct{}
	doneCh chan struct{}
}

func NewReplicator(store *DirStore, dataDir string, database *db.Database, interval time.Duration) *Replicator {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	inst := randHex(6)
	return &Replicator{
		store:     store,
		dataDir:   dataDir,
		database:  database,
		interval:  interval,
		keep:      5,
		heartbeat: 30 * time.Second,
		instance:  inst,
		status:    Status{Instance: inst},
		stopCh:    make(chan struct{}),
		doneCh:    make(chan struct{}),
	}
}

func (r *Replicator) Start() error {
	if err := r.takeLease(false); err != nil {
		return err
	}
	if err := CheckBase(r.store, r.dataDir); err != nil {
		_ = r.takeLease(true)
		return err
	}
	go r.run()
	return nil
}

func (r *Replicator) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status
}

func (r *Replicator) Stop(finalPush bool) {
	select {
	case <-r.stopCh:
		return
	default:
		close(r.stopCh)
	}
	<-r.doneCh
	if finalPush {
		if _, err := r.PushIfChanged(); err != nil {
			log.Printf("final snapshot push failed: %v", err)
		}
		r.mu.Lock()
		fenced := r.fenced
		r.mu.Unlock()
		if !fenced && r.stillOwner() {
			_ = r.takeLease(true)
		}
	}
}

func (r *Replicator) run() {
	defer close(r.doneCh)
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-r.stopCh:
			return
		case <-ticker.C:
			if _, err := r.PushIfChanged(); err != nil {
				r.mu.Lock()
				r.status.LastError = err.Error()
				r.mu.Unlock()
				log.Printf("replication push failed: %v", err)
			}
			r.mu.Lock()
			needHB := !r.fenced && time.Since(r.lastHeartbeat) > r.heartbeat
			r.mu.Unlock()
			if needHB && r.stillOwner() {
				_ = r.takeLease(false)
			}
		}
	}
}

func (r *Replicator) takeLease(released bool) error {
	r.mu.Lock()
	snap := r.status.LastSnapshot
	r.mu.Unlock()
	now := float64(time.Now().UnixNano()) / 1e9
	data, _ := json.Marshal(Lease{
		Instance:  r.instance,
		Heartbeat: now,
		Released:  released,
		Snapshot:  snap,
	})
	if err := r.store.PutBytes(LeaseFile, data); err != nil {
		return err
	}
	r.mu.Lock()
	r.lastHeartbeat = time.Now()
	r.mu.Unlock()
	return nil
}

func (r *Replicator) stillOwner() bool {
	lease, err := readJSON[Lease](r.store, LeaseFile)
	if err != nil {
		return false
	}
	return lease == nil || lease.Instance == r.instance
}

func (r *Replicator) PushIfChanged() (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	gen := r.database.Generation()
	if r.fenced || (r.hasPushed && gen == r.pushedGen) {
		return false, nil
	}
	if !r.stillOwner() {
		r.fenced = true
		r.status.Fenced = true
		return false, nil
	}
	started := time.Now()
	if err := r.pushLocked(gen); err != nil {
		return false, err
	}
	r.pushedGen = gen
	r.hasPushed = true
	now := float64(time.Now().UnixNano()) / 1e9
	dur := time.Since(started).Seconds()
	r.status.LastPushAt = &now
	r.status.LastPushSeconds = &dur
	r.status.LastError = ""
	r.status.Pushes++
	return true, nil
}

func (r *Replicator) pushLocked(gen int64) error {
	tmpDir, err := os.MkdirTemp(r.dataDir, ".snap-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	snapPath := filepath.Join(tmpDir, "snapshot.db")
	if err := r.database.Snapshot(snapPath); err != nil {
		return err
	}
	conn, err := db.OpenSingle(snapPath)
	if err != nil {
		return err
	}
	keys, err := queryStorageKeys(conn)
	_ = conn.Close()
	if err != nil {
		return err
	}
	if r.uploadedBlobs == nil {
		r.uploadedBlobs = map[string]bool{}
		existing, _ := r.store.List("blobs")
		for _, p := range existing {
			if strings.HasPrefix(p, "blobs/") {
				r.uploadedBlobs[strings.TrimPrefix(p, "blobs/")] = true
			}
		}
	}
	objectsDir := filepath.Join(r.dataDir, "blobs", "objects")
	for _, k := range keys {
		if r.uploadedBlobs[k] {
			continue
		}
		local := filepath.Join(objectsDir, filepath.FromSlash(k))
		if _, err := os.Stat(local); err == nil {
			if err := r.store.PutFile(local, "blobs/"+k); err != nil {
				return err
			}
			r.uploadedBlobs[k] = true
		}
	}
	sum, err := fileSHA256(snapPath)
	if err != nil {
		return err
	}
	info, err := os.Stat(snapPath)
	if err != nil {
		return err
	}
	stamp := time.Now().UTC().Format("20060102T150405")
	name := fmt.Sprintf("snapshots/%s-%s-%d.db", stamp, r.instance, gen)
	if err := r.store.PutFile(snapPath, name); err != nil {
		return err
	}
	_ = writeBase(r.dataDir, r.status.LastSnapshot, name)
	manifest := Manifest{
		Snapshot:   name,
		SHA256:     sum,
		Size:       info.Size(),
		CreatedAt:  float64(time.Now().UnixNano()) / 1e9,
		Instance:   r.instance,
		Generation: gen,
	}
	mBytes, _ := json.Marshal(manifest)
	if err := r.store.PutBytes(LatestFile, mBytes); err != nil {
		return err
	}
	_ = writeBase(r.dataDir, name, "")
	r.status.LastSnapshot = name

	// Prune old snapshots beyond r.keep.
	snaps, err := r.store.List("snapshots")
	if err == nil {
		var dbs []string
		for _, p := range snaps {
			if strings.HasSuffix(p, ".db") {
				dbs = append(dbs, p)
			}
		}
		if len(dbs) > r.keep {
			r.store.Delete(dbs[:len(dbs)-r.keep])
		}
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	fh, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer fh.Close()
	h := sha256.New()
	if _, err := io.Copy(h, fh); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
