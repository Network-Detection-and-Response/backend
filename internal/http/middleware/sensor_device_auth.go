package middleware

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"strings"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/http/response"
	"github.com/Network-Detection-and-Response/backend/internal/secrets"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	ContextDeviceIDKey           = "sensor_device_id"
	ContextSensorOrganizationKey = "sensor_organization_id"
	ContextSensorIDKey           = "sensor_sensor_id"
	ContextAuthenticatedDevice   = "sensor_authenticated_device"
	ContextSensorLegacyAuthKey   = "sensor_legacy_auth"

	sensorIDHeader = "X-Sensor-Id"
)

// DeviceKeyResolver looks up per-device API keys and legacy devices.
type DeviceKeyResolver interface {
	ResolveDeviceByAPIKeyID(ctx context.Context, keyID string) (domain.DeviceAPIKey, domain.Device, domain.Organization, error)
	TouchAPIKeyLastUsed(ctx context.Context, keyRowID uuid.UUID, now time.Time) error
	GetLegacyDeviceForSensor(ctx context.Context, sensorID string) (domain.Device, domain.Organization, error)
}

// SensorDeviceAuth authenticates sensors via per-device hashed API keys.
// When legacyFallbackKey is non-empty and legacyEnabled, the shared SENSOR_API_KEY
// still maps to the legacy core_switch_mirror device for controlled production transition.
func SensorDeviceAuth(resolver DeviceKeyResolver, legacyFallbackKey string, legacyEnabled bool) gin.HandlerFunc {
	var legacyDigest [32]byte
	hasLegacy := legacyEnabled && strings.TrimSpace(legacyFallbackKey) != ""
	if hasLegacy {
		legacyDigest = sha256.Sum256([]byte(legacyFallbackKey))
	}

	return func(c *gin.Context) {
		provided := strings.TrimSpace(c.GetHeader(sensorAPIKeyHeader))
		if provided == "" {
			response.WriteUnauthorized(c, "missing X-Sensor-API-Key header")
			return
		}

		now := time.Now().UTC()

		// Prefer per-device key format.
		if keyID, ok := secrets.ParseDeviceAPIKey(provided); ok && resolver != nil {
			apiKey, device, org, err := resolver.ResolveDeviceByAPIKeyID(c.Request.Context(), keyID)
			if err != nil {
				if err == pgx.ErrNoRows {
					response.WriteUnauthorized(c, "invalid sensor API key")
					return
				}
				response.WriteError(c, 500, response.CodeInternal, "sensor auth failed")
				return
			}
			providedHash := secrets.HashToken(provided)
			if !apiKey.IsUsable() || !secrets.EqualHash(apiKey.SecretHash, providedHash) {
				response.WriteUnauthorized(c, "invalid sensor API key")
				return
			}
			if !device.CanIngest() {
				response.WriteUnauthorized(c, "invalid sensor API key")
				return
			}
			if org.Status != domain.OrgStatusActive && org.Status != domain.OrgStatusSystem {
				response.WriteUnauthorized(c, "invalid sensor API key")
				return
			}
			bindSensorContext(c, device, org, false)
			go func() {
				_ = resolver.TouchAPIKeyLastUsed(context.Background(), apiKey.ID, now)
			}()
			c.Next()
			return
		}

		// Legacy shared key (transition only).
		if hasLegacy {
			providedDigest := sha256.Sum256([]byte(provided))
			if subtle.ConstantTimeCompare(providedDigest[:], legacyDigest[:]) == 1 {
				sensorID := strings.TrimSpace(c.GetHeader(sensorIDHeader))
				if sensorID == "" {
					sensorID = "core_switch_mirror"
				}
				if resolver == nil {
					response.WriteUnauthorized(c, "invalid sensor API key")
					return
				}
				device, org, err := resolver.GetLegacyDeviceForSensor(c.Request.Context(), sensorID)
				if err != nil {
					// Fall back to known bootstrap device id path via core_switch_mirror.
					if sensorID != "core_switch_mirror" {
						device, org, err = resolver.GetLegacyDeviceForSensor(c.Request.Context(), "core_switch_mirror")
					}
					if err != nil {
						response.WriteUnauthorized(c, "invalid sensor API key")
						return
					}
				}
				if !device.CanIngest() {
					response.WriteUnauthorized(c, "invalid sensor API key")
					return
				}
				bindSensorContext(c, device, org, true)
				c.Next()
				return
			}
		}

		response.WriteUnauthorized(c, "invalid sensor API key")
	}
}

func bindSensorContext(c *gin.Context, device domain.Device, org domain.Organization, legacy bool) {
	c.Set(ContextDeviceIDKey, device.ID)
	c.Set(ContextSensorOrganizationKey, org.ID)
	c.Set(ContextSensorIDKey, device.SensorID)
	c.Set(ContextSensorLegacyAuthKey, legacy)
	c.Set(ContextAuthenticatedDevice, domain.AuthenticatedDevice{
		Device:         device,
		Organization:   org,
		LegacyFallback: legacy,
	})
}

// DeviceIDFromContext returns the authenticated device id for sensor routes.
func DeviceIDFromContext(c *gin.Context) (uuid.UUID, bool) {
	v, ok := c.Get(ContextDeviceIDKey)
	if !ok {
		return uuid.Nil, false
	}
	id, ok := v.(uuid.UUID)
	return id, ok
}

// SensorOrganizationIDFromContext returns the org bound to the sensor credential.
func SensorOrganizationIDFromContext(c *gin.Context) (uuid.UUID, bool) {
	v, ok := c.Get(ContextSensorOrganizationKey)
	if !ok {
		return uuid.Nil, false
	}
	id, ok := v.(uuid.UUID)
	return id, ok
}

// AuthenticatedDeviceFromContext returns the full sensor identity.
func AuthenticatedDeviceFromContext(c *gin.Context) (domain.AuthenticatedDevice, bool) {
	v, ok := c.Get(ContextAuthenticatedDevice)
	if !ok {
		return domain.AuthenticatedDevice{}, false
	}
	d, ok := v.(domain.AuthenticatedDevice)
	return d, ok
}
