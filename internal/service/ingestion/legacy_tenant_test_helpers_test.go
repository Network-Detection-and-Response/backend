package ingestion_test

import (
	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/service/ingestion"
	"github.com/google/uuid"
)

// bindLegacyTenant scopes decoded batch jobs to the legacy organization and resolved device row.
func bindLegacyTenant(job *ingestion.BatchJob, deviceID uuid.UUID) {
	job.OrganizationID = domain.LegacyOrganizationID
	job.DeviceID = deviceID
	for i := range job.Flows {
		job.Flows[i].OrganizationID = domain.LegacyOrganizationID
		job.Flows[i].DeviceID = deviceID
	}
}