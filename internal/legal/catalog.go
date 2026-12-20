package legal

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

//go:embed catalog.json documents/*.md
var catalogFS embed.FS

const (
	TypeUserAgreement       = "user_agreement"
	TypePrivacyPolicy       = "privacy_policy"
	TypePersonalDataConsent = "personal_data_consent"

	MethodRegistrationCheckbox = "registration_checkbox"
	MethodReacceptCheckbox     = "reaccept_checkbox"
	MethodTelegramLinkConsent  = "telegram_link_consent"
	MethodTelegramUnlink       = "telegram_unlink"
)

// Document is a published legal edition loaded from the embedded catalog.
type Document struct {
	Type                   string
	Slug                   string
	Title                  string
	Version                string
	EffectiveDate          string
	Content                string
	ContentSHA256          string
	RequiredAtRegistration bool
	RequiresReacceptance   bool
}

type catalogFile struct {
	Documents []catalogEntry `json:"documents"`
}

type catalogEntry struct {
	Type                   string `json:"type"`
	Slug                   string `json:"slug"`
	Title                  string `json:"title"`
	Version                string `json:"version"`
	EffectiveDate          string `json:"effective_date"`
	File                   string `json:"file"`
	RequiredAtRegistration bool   `json:"required_at_registration"`
	RequiresReacceptance   bool   `json:"requires_reacceptance"`
}

var (
	loadOnce sync.Once
	loaded   []Document
	loadErr  error
	byType   map[string]Document
	bySlug   map[string]Document
)

// Load returns the current catalog editions. Content hashes are SHA-256 of the exact UTF-8 bytes.
func Load() ([]Document, error) {
	loadOnce.Do(func() {
		raw, err := catalogFS.ReadFile("catalog.json")
		if err != nil {
			loadErr = fmt.Errorf("read legal catalog: %w", err)
			return
		}
		var file catalogFile
		if err := json.Unmarshal(raw, &file); err != nil {
			loadErr = fmt.Errorf("parse legal catalog: %w", err)
			return
		}
		if len(file.Documents) == 0 {
			loadErr = fmt.Errorf("legal catalog is empty")
			return
		}
		byType = make(map[string]Document, len(file.Documents))
		bySlug = make(map[string]Document, len(file.Documents))
		for _, entry := range file.Documents {
			body, err := catalogFS.ReadFile(entry.File)
			if err != nil {
				loadErr = fmt.Errorf("read legal document %s: %w", entry.File, err)
				return
			}
			sum := sha256.Sum256(body)
			doc := Document{
				Type:                   strings.TrimSpace(entry.Type),
				Slug:                   strings.TrimSpace(entry.Slug),
				Title:                  strings.TrimSpace(entry.Title),
				Version:                strings.TrimSpace(entry.Version),
				EffectiveDate:          strings.TrimSpace(entry.EffectiveDate),
				Content:                string(body),
				ContentSHA256:          hex.EncodeToString(sum[:]),
				RequiredAtRegistration: entry.RequiredAtRegistration,
				RequiresReacceptance:   entry.RequiresReacceptance,
			}
			if doc.Type == "" || doc.Version == "" || doc.Content == "" {
				loadErr = fmt.Errorf("legal document %s is incomplete", entry.File)
				return
			}
			if _, err := time.Parse("2006-01-02", doc.EffectiveDate); err != nil {
				loadErr = fmt.Errorf("legal document %s has invalid effective_date", entry.File)
				return
			}
			loaded = append(loaded, doc)
			byType[doc.Type] = doc
			bySlug[doc.Slug] = doc
		}
	})
	if loadErr != nil {
		return nil, loadErr
	}
	out := make([]Document, len(loaded))
	copy(out, loaded)
	return out, nil
}

// Current returns the current edition of a document type.
func Current(docType string) (Document, error) {
	if _, err := Load(); err != nil {
		return Document{}, err
	}
	doc, ok := byType[docType]
	if !ok {
		return Document{}, fmt.Errorf("unknown legal document type %q", docType)
	}
	return doc, nil
}

// CurrentBySlug returns the current edition by public URL slug.
func CurrentBySlug(slug string) (Document, error) {
	if _, err := Load(); err != nil {
		return Document{}, err
	}
	doc, ok := bySlug[slug]
	if !ok {
		return Document{}, fmt.Errorf("unknown legal document slug %q", slug)
	}
	return doc, nil
}

// SHA256Hex hashes document content the same way the catalog does.
func SHA256Hex(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}
