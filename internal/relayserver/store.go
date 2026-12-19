package relayserver

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	ErrOriginTaken = errors.New("origin is already registered")
	ErrNotFound    = errors.New("instance not found")
)

// Instance is a Nexora instance registered with this relay.
type Instance struct {
	ID        string    `json:"id"`
	Origin    string    `json:"origin"`
	Name      string    `json:"name"`
	TokenHash string    `json:"token_hash"`
	Disabled  bool      `json:"disabled,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type instanceFile struct {
	Version   int         `json:"version"`
	Instances []*Instance `json:"instances"`
}

// Store holds registered instances and persists them to data_dir/instances.json.
type Store struct {
	mu       sync.Mutex
	path     string
	byOrigin map[string]*Instance
	byHash   map[string]*Instance
}

func newStore(dataDir string) (*Store, error) {
	s := &Store{
		path:     filepath.Join(dataDir, "instances.json"),
		byOrigin: map[string]*Instance{},
		byHash:   map[string]*Instance{},
	}
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read instance registry: %w", err)
	}
	var file instanceFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("parse instance registry: %w", err)
	}
	for _, inst := range file.Instances {
		if inst == nil || inst.Origin == "" || inst.TokenHash == "" {
			continue
		}
		copied := *inst
		s.byOrigin[copied.Origin] = &copied
		s.byHash[copied.TokenHash] = &copied
	}
	return s, nil
}

func (s *Store) persistLocked() error {
	list := make([]*Instance, 0, len(s.byOrigin))
	for _, inst := range s.byOrigin {
		copied := *inst
		list = append(list, &copied)
	}
	data, err := json.MarshalIndent(instanceFile{Version: 1, Instances: list}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".instances-*.json")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	_ = os.Chmod(tmpPath, 0o600)
	if err := os.Rename(tmpPath, s.path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func (s *Store) Register(origin, name, tokenHash string) (*Instance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.byOrigin[origin]; exists {
		return nil, ErrOriginTaken
	}
	inst := &Instance{
		ID:        randomHex(16),
		Origin:    origin,
		Name:      name,
		TokenHash: tokenHash,
		CreatedAt: time.Now().UTC(),
	}
	s.byOrigin[origin] = inst
	s.byHash[tokenHash] = inst
	if err := s.persistLocked(); err != nil {
		delete(s.byOrigin, origin)
		delete(s.byHash, tokenHash)
		return nil, err
	}
	copied := *inst
	return &copied, nil
}

func (s *Store) LookupTokenHash(hash string) (*Instance, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inst, ok := s.byHash[hash]
	if !ok {
		return nil, false
	}
	copied := *inst
	return &copied, true
}

func (s *Store) GetByOrigin(origin string) (*Instance, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inst, ok := s.byOrigin[origin]
	if !ok {
		return nil, false
	}
	copied := *inst
	return &copied, true
}

func (s *Store) RotateToken(origin, newHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	inst, ok := s.byOrigin[origin]
	if !ok {
		return ErrNotFound
	}
	oldHash := inst.TokenHash
	delete(s.byHash, oldHash)
	inst.TokenHash = newHash
	s.byHash[newHash] = inst
	if err := s.persistLocked(); err != nil {
		delete(s.byHash, newHash)
		inst.TokenHash = oldHash
		s.byHash[oldHash] = inst
		return err
	}
	return nil
}

func (s *Store) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byOrigin)
}

// GetByID returns a registered instance by its stable ID.
func (s *Store) GetByID(id string) (*Instance, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, inst := range s.byOrigin {
		if inst.ID == id {
			copied := *inst
			return &copied, true
		}
	}
	return nil, false
}

// SetDisabled enables or suspends an instance without revoking its token.
func (s *Store) SetDisabled(id string, disabled bool) (*Instance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var target *Instance
	for _, inst := range s.byOrigin {
		if inst.ID == id {
			target = inst
			break
		}
	}
	if target == nil {
		return nil, ErrNotFound
	}
	old := target.Disabled
	target.Disabled = disabled
	if err := s.persistLocked(); err != nil {
		target.Disabled = old
		return nil, err
	}
	copied := *target
	return &copied, nil
}

// Delete removes an instance and invalidates its token immediately.
func (s *Store) Delete(id string) (*Instance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var target *Instance
	for _, inst := range s.byOrigin {
		if inst.ID == id {
			target = inst
			break
		}
	}
	if target == nil {
		return nil, ErrNotFound
	}
	delete(s.byOrigin, target.Origin)
	delete(s.byHash, target.TokenHash)
	if err := s.persistLocked(); err != nil {
		s.byOrigin[target.Origin] = target
		s.byHash[target.TokenHash] = target
		return nil, err
	}
	copied := *target
	return &copied, nil
}

// NormalizeOrigin validates and canonicalizes an instance origin
// (scheme://host[:port], no path or query).
func NormalizeOrigin(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid origin: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("origin scheme must be http or https")
	}
	if u.Host == "" || u.User != nil {
		return "", errors.New("origin must include a host and no userinfo")
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("origin must not include a path")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("origin must not include a query or fragment")
	}
	return scheme + "://" + strings.ToLower(u.Host), nil
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return hex.EncodeToString(buf)
}

func randomToken() string {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return "nrel_" + base64.RawURLEncoding.EncodeToString(buf)
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// List returns all registered instances without token hashes.
func (s *Store) List() []Instance {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Instance, 0, len(s.byOrigin))
	for _, inst := range s.byOrigin {
		copied := *inst
		out = append(out, copied)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Origin < out[j].Origin })
	return out
}
