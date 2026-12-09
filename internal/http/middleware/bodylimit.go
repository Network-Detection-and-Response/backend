package middleware

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// LimitRequestBody wraps the request body so reads beyond maxBytes fail.
// Callers should map *http.MaxBytesError to HTTP 413.
func LimitRequestBody(maxBytes int64) gin.HandlerFunc {
	return LimitRequestBodyWithPCAP(maxBytes, maxBytes)
}

// LimitRequestBodyWithPCAP applies defaultMax for normal APIs and pcapMax for
// sensor PCAP upload endpoints (multipart).
func LimitRequestBodyWithPCAP(defaultMax, pcapMax int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		maxBytes := defaultMax
		path := c.Request.URL.Path
		if pcapMax > 0 && strings.Contains(path, "/sensor/pcap/") && strings.HasSuffix(path, "/upload") {
			maxBytes = pcapMax
		}
		if c.Request.Body != nil && maxBytes > 0 {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBytes)
		}
		c.Next()
	}
}
