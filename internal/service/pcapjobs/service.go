package pcapjobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	cmdsvc "github.com/Network-Detection-and-Response/backend/internal/service/commands"
	"github.com/google/uuid"
)

var (
	ErrValidation = errors.New("pcap validation error")
	ErrNotFound   = errors.New("pcap artifact not found")
	ErrForbidden  = errors.New("pcap access forbidden")
)

var bpfSafe = regexp.MustCompile(`^[a-zA-Z0-9\s\.\-_:/()]+$`)

// CommandPlane creates/looks up sensor commands.
type CommandPlane interface {
	Create(ctx context.Context, in cmdsvc.CreateInput) (domain.SensorCommand, error)
	Get(ctx context.Context, id uuid.UUID) (domain.SensorCommand, error)
}

// ArtifactStore persists PCAP metadata.
type ArtifactStore interface {
	InsertPCAPArtifact(ctx context.Context, a domain.PCAPArtifact) error
	GetPCAPArtifactByID(ctx context.Context, id uuid.UUID) (domain.PCAPArtifact, error)
	GetPCAPArtifactByCommandID(ctx context.Context, commandID uuid.UUID) (domain.PCAPArtifact, error)
	SoftDeleteExpiredPCAPArtifacts(ctx context.Context, now time.Time, limit int) ([]domain.PCAPArtifact, error)
	GetSensorCommandByID(ctx context.Context, id uuid.UUID) (domain.SensorCommand, error)
}

// Service manages PCAP jobs and file storage.
type Service struct {
	commands   CommandPlane
	store      ArtifactStore
	storageDir string
	maxBytes   int64
	retention  time.Duration
	now        func() time.Time
}

// Config for PCAP storage.
type Config struct {
	StorageDir string
	MaxBytes   int64
	Retention  time.Duration
}

// New builds a PCAP service. StorageDir must be a private directory (not web root).
func New(commands CommandPlane, store ArtifactStore, cfg Config) (*Service, error) {
	dir := strings.TrimSpace(cfg.StorageDir)
	if dir == "" {
		dir = filepath.Join(os.TempDir(), "ndr-pcap")
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("pcap storage dir: %w", err)
	}
	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = domain.PCAPDefaultMaxBytes
	}
	if maxBytes > domain.PCAPHardMaxBytes {
		maxBytes = domain.PCAPHardMaxBytes
	}
	ret := cfg.Retention
	if ret <= 0 {
		ret = domain.PCAPDefaultRetention
	}
	return &Service{
		commands:   commands,
		store:      store,
		storageDir: dir,
		maxBytes:   maxBytes,
		retention:  ret,
		now:        func() time.Time { return time.Now().UTC() },
	}, nil
}

// StorageDir returns the configured private directory.
func (s *Service) StorageDir() string { return s.storageDir }

// MaxBytes returns the configured upload/capture size cap.
func (s *Service) MaxBytes() int64 { return s.maxBytes }

// RequestInput is the operator request to start a capture.
type RequestInput struct {
	SensorID        string
	DurationSeconds int
	MaxBytes        int64
	BPFFilter       string
	InterfaceHint   string
	CreatedBy       *uuid.UUID
	RelatedIncident *uuid.UUID
	RelatedNodeID   string
	IdempotencyKey  string
}

// Request creates a pcap_capture command.
func (s *Service) Request(ctx context.Context, in RequestInput) (domain.SensorCommand, error) {
	dur := in.DurationSeconds
	if dur <= 0 {
		dur = domain.PCAPDefaultDurationSec
	}
	if dur > domain.PCAPMaxDurationSeconds {
		return domain.SensorCommand{}, fmt.Errorf("%w: duration_seconds max is %d", ErrValidation, domain.PCAPMaxDurationSeconds)
	}
	maxBytes := in.MaxBytes
	if maxBytes <= 0 {
		maxBytes = s.maxBytes
	}
	if maxBytes > s.maxBytes {
		maxBytes = s.maxBytes
	}
	filter := strings.TrimSpace(in.BPFFilter)
	if filter != "" && !bpfSafe.MatchString(filter) {
		return domain.SensorCommand{}, fmt.Errorf("%w: bpf_filter contains unsupported characters", ErrValidation)
	}
	payload, _ := json.Marshal(domain.PCAPCapturePayload{
		DurationSeconds: dur,
		MaxBytes:        maxBytes,
		BPFFilter:       filter,
		InterfaceHint:   strings.TrimSpace(in.InterfaceHint),
	})
	ttl := time.Duration(dur+90) * time.Second
	return s.commands.Create(ctx, cmdsvc.CreateInput{
		SensorID:        in.SensorID,
		CommandType:     domain.CommandTypePCAPCapture,
		Payload:         payload,
		TTL:             ttl,
		IdempotencyKey:  in.IdempotencyKey,
		CreatedBy:       in.CreatedBy,
		RelatedIncident: in.RelatedIncident,
		RelatedNodeID:   in.RelatedNodeID,
	})
}

// StoreUpload validates and stores a PCAP upload from a sensor for a command.
func (s *Service) StoreUpload(ctx context.Context, commandID uuid.UUID, sensorID string, fileName string, r io.Reader, sizeHint int64) (domain.PCAPArtifact, error) {
	cmd, err := s.store.GetSensorCommandByID(ctx, commandID)
	if err != nil {
		if stringsContainsNoRows(err) {
			return domain.PCAPArtifact{}, ErrNotFound
		}
		return domain.PCAPArtifact{}, err
	}
	if cmd.SensorID != sensorID {
		return domain.PCAPArtifact{}, ErrForbidden
	}
	if cmd.CommandType != domain.CommandTypePCAPCapture {
		return domain.PCAPArtifact{}, fmt.Errorf("%w: command is not pcap_capture", ErrValidation)
	}
	if existing, err := s.store.GetPCAPArtifactByCommandID(ctx, commandID); err == nil {
		return existing, nil // idempotent re-upload
	} else if !errors.Is(err, postgres.ErrPCAPArtifactNotFound) {
		return domain.PCAPArtifact{}, err
	}

	safeName := sanitizeFileName(fileName)
	artifactID := uuid.New()
	storageKey := filepath.ToSlash(filepath.Join(sensorID, commandID.String(), artifactID.String()+".pcap"))
	absPath := filepath.Join(s.storageDir, filepath.FromSlash(storageKey))
	if err := os.MkdirAll(filepath.Dir(absPath), 0o750); err != nil {
		return domain.PCAPArtifact{}, err
	}

	f, err := os.OpenFile(absPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return domain.PCAPArtifact{}, err
	}
	defer f.Close()

	h := sha256.New()
	limited := io.LimitReader(r, s.maxBytes+1)
	n, err := io.Copy(io.MultiWriter(f, h), limited)
	if err != nil {
		_ = os.Remove(absPath)
		return domain.PCAPArtifact{}, err
	}
	if n > s.maxBytes {
		_ = os.Remove(absPath)
		return domain.PCAPArtifact{}, fmt.Errorf("%w: file exceeds max_bytes", ErrValidation)
	}
	if sizeHint > 0 && n == 0 {
		_ = os.Remove(absPath)
		return domain.PCAPArtifact{}, fmt.Errorf("%w: empty upload", ErrValidation)
	}

	now := s.now()
	art := domain.PCAPArtifact{
		ID:          artifactID,
		CommandID:   commandID,
		SensorID:    sensorID,
		FileName:    safeName,
		StorageKey:  storageKey,
		SizeBytes:   n,
		SHA256Hex:   hex.EncodeToString(h.Sum(nil)),
		ContentType: "application/vnd.tcpdump.pcap",
		CreatedAt:   now,
		ExpiresAt:   now.Add(s.retention),
		CreatedBy:   cmd.CreatedBy,
	}
	if err := s.store.InsertPCAPArtifact(ctx, art); err != nil {
		_ = os.Remove(absPath)
		return domain.PCAPArtifact{}, err
	}
	return art, nil
}

// OpenForDownload opens the file for an authenticated operator download.
func (s *Service) OpenForDownload(ctx context.Context, artifactID uuid.UUID) (domain.PCAPArtifact, *os.File, error) {
	art, err := s.store.GetPCAPArtifactByID(ctx, artifactID)
	if err != nil {
		if errors.Is(err, postgres.ErrPCAPArtifactNotFound) || stringsContainsNoRows(err) {
			return domain.PCAPArtifact{}, nil, ErrNotFound
		}
		return domain.PCAPArtifact{}, nil, err
	}
	if !art.IsDownloadable(s.now()) {
		return domain.PCAPArtifact{}, nil, ErrNotFound
	}
	// Path traversal guard: resolve under storageDir only.
	abs := filepath.Join(s.storageDir, filepath.FromSlash(art.StorageKey))
	cleanRoot, err := filepath.Abs(s.storageDir)
	if err != nil {
		return domain.PCAPArtifact{}, nil, err
	}
	cleanFile, err := filepath.Abs(abs)
	if err != nil {
		return domain.PCAPArtifact{}, nil, err
	}
	rel, err := filepath.Rel(cleanRoot, cleanFile)
	if err != nil || strings.HasPrefix(rel, "..") {
		return domain.PCAPArtifact{}, nil, ErrForbidden
	}
	f, err := os.Open(cleanFile)
	if err != nil {
		return domain.PCAPArtifact{}, nil, ErrNotFound
	}
	return art, f, nil
}

// GetByCommand returns artifact metadata for a command.
func (s *Service) GetByCommand(ctx context.Context, commandID uuid.UUID) (domain.PCAPArtifact, error) {
	art, err := s.store.GetPCAPArtifactByCommandID(ctx, commandID)
	if errors.Is(err, postgres.ErrPCAPArtifactNotFound) {
		return domain.PCAPArtifact{}, ErrNotFound
	}
	return art, err
}

// CleanupExpired soft-deletes DB rows and removes files.
func (s *Service) CleanupExpired(ctx context.Context, limit int) (int, error) {
	arts, err := s.store.SoftDeleteExpiredPCAPArtifacts(ctx, s.now(), limit)
	if err != nil {
		return 0, err
	}
	for _, a := range arts {
		abs := filepath.Join(s.storageDir, filepath.FromSlash(a.StorageKey))
		_ = os.Remove(abs)
	}
	return len(arts), nil
}

func sanitizeFileName(name string) string {
	name = filepath.Base(strings.TrimSpace(name))
	name = strings.ReplaceAll(name, "..", "")
	if name == "" || name == "." || name == string(filepath.Separator) {
		return "capture.pcap"
	}
	if !strings.HasSuffix(strings.ToLower(name), ".pcap") && !strings.HasSuffix(strings.ToLower(name), ".pcapng") {
		name += ".pcap"
	}
	return name
}

func stringsContainsNoRows(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no rows")
}
