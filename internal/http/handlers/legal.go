package handlers

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Network-Detection-and-Response/backend/internal/http/middleware"
	"github.com/Network-Detection-and-Response/backend/internal/http/response"
	"github.com/Network-Detection-and-Response/backend/internal/legal"
	legalsvc "github.com/Network-Detection-and-Response/backend/internal/service/legal"
	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
)

// Legal serves public documents and authenticated acceptance status.
type Legal struct {
	Service *legalsvc.Service
}

type legalDocMetaDTO struct {
	Type                   string `json:"type"`
	Slug                   string `json:"slug"`
	Title                  string `json:"title"`
	Version                string `json:"version"`
	EffectiveDate          string `json:"effective_date"`
	ContentSHA256          string `json:"content_sha256"`
	RequiredAtRegistration bool   `json:"required_at_registration"`
	RequiresReacceptance   bool   `json:"requires_reacceptance"`
	Path                   string `json:"path"`
}

type legalDocDTO struct {
	legalDocMetaDTO
	Content string `json:"content"`
}

type reacceptRequest struct {
	Accepted             bool   `json:"accepted"`
	UserAgreementVersion string `json:"user_agreement_version"`
}

// Current handles GET /api/v1/legal/current.
func (h *Legal) Current(c *gin.Context) {
	docs, err := h.Service.CurrentDocuments()
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "Не удалось загрузить юридические документы")
		return
	}
	out := make([]legalDocMetaDTO, 0, len(docs))
	for _, d := range docs {
		out = append(out, toLegalMeta(d))
	}
	response.WriteData(c, http.StatusOK, gin.H{
		"documents":            out,
		"acceptance_required":  h.Service.AcceptanceRequired,
		"documents_are_draft":  legalsvc.DocumentsAreDraft(),
	})
}

// GetDocument handles GET /api/v1/legal/documents/:type and optional ?version=.
func (h *Legal) GetDocument(c *gin.Context) {
	docType := resolveDocType(c.Param("type"))
	if docType == "" {
		response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "Документ не найден")
		return
	}
	edition, err := h.Service.GetDocument(c.Request.Context(), docType, strings.TrimSpace(c.Query("version")))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			response.WriteError(c, http.StatusNotFound, response.CodeNotFound, "Документ не найден")
			return
		}
		if errors.Is(err, legalsvc.ErrEditionHashMismatch) {
			response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "Не удалось загрузить документ")
			return
		}
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "Не удалось загрузить документ")
		return
	}
	slug, path := slugAndPath(edition.DocumentType)
	response.WriteData(c, http.StatusOK, legalDocDTO{
		legalDocMetaDTO: legalDocMetaDTO{
			Type:                   edition.DocumentType,
			Slug:                   slug,
			Title:                  edition.Title,
			Version:                edition.Version,
			EffectiveDate:          edition.EffectiveAt.UTC().Format("2006-01-02"),
			ContentSHA256:          edition.ContentSHA256,
			RequiredAtRegistration: edition.RequiredAtRegistration,
			RequiresReacceptance:   edition.RequiresReacceptance,
			Path:                   path,
		},
		Content: edition.Content,
	})
}

// Status handles GET /api/v1/legal/status.
func (h *Legal) Status(c *gin.Context) {
	userID, ok := middleware.UserIDFromContext(c)
	if !ok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	st, err := h.Service.StatusForUser(c.Request.Context(), userID)
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "Не удалось получить статус принятия документов")
		return
	}
	response.WriteData(c, http.StatusOK, st)
}

// Reaccept handles POST /api/v1/legal/accept.
func (h *Legal) Reaccept(c *gin.Context) {
	userID, ok := middleware.UserIDFromContext(c)
	if !ok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}
	var req reacceptRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "Некорректное тело запроса")
		return
	}
	err := h.Service.Reaccept(c.Request.Context(), userID, req.Accepted, req.UserAgreementVersion)
	switch {
	case errors.Is(err, legalsvc.ErrAcceptanceRequired):
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "Необходимо принять условия Пользовательского соглашения")
	case errors.Is(err, legalsvc.ErrOutdatedVersion):
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "Принята устаревшая редакция Пользовательского соглашения")
	case errors.Is(err, legalsvc.ErrUnknownVersion):
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation, "Указана неизвестная редакция Пользовательского соглашения")
	case err != nil:
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal, "Не удалось сохранить принятие соглашения")
	default:
		response.WriteData(c, http.StatusOK, gin.H{"ok": true})
	}
}

func toLegalMeta(d legal.Document) legalDocMetaDTO {
	_, path := slugAndPath(d.Type)
	return legalDocMetaDTO{
		Type:                   d.Type,
		Slug:                   d.Slug,
		Title:                  d.Title,
		Version:                d.Version,
		EffectiveDate:          d.EffectiveDate,
		ContentSHA256:          d.ContentSHA256,
		RequiredAtRegistration: d.RequiredAtRegistration,
		RequiresReacceptance:   d.RequiresReacceptance,
		Path:                   path,
	}
}

func resolveDocType(raw string) string {
	switch strings.TrimSpace(raw) {
	case legal.TypeUserAgreement, "terms":
		return legal.TypeUserAgreement
	case legal.TypePrivacyPolicy, "privacy":
		return legal.TypePrivacyPolicy
	case legal.TypePersonalDataConsent, "personal-data-consent":
		return legal.TypePersonalDataConsent
	default:
		return ""
	}
}

func slugAndPath(docType string) (slug, path string) {
	switch docType {
	case legal.TypeUserAgreement:
		return "terms", "/legal/terms"
	case legal.TypePrivacyPolicy:
		return "privacy", "/legal/privacy"
	case legal.TypePersonalDataConsent:
		return "personal-data-consent", "/legal/personal-data-consent"
	default:
		return docType, "/legal"
	}
}
