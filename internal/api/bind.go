package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"github.com/gin-gonic/gin"
)

// bindJSONStrict decodes the request body into v and rejects unknown fields so
// callers get an explicit error when they send a misspelled key instead of
// silently dropping it (which previously let "dst_ip" or "max_conns_per_src"
// pass through as an empty/unchanged rule).
func bindJSONStrict(c *gin.Context, v any) error {
	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		return fmt.Errorf("read body: %w", err)
	}
	c.Request.Body = io.NopCloser(bytes.NewReader(body))
	if len(bytes.TrimSpace(body)) == 0 {
		return fmt.Errorf("empty request body")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid request: %w", err)
	}
	// Reject trailing garbage / multiple JSON values.
	if dec.More() {
		return fmt.Errorf("invalid request: unexpected data after JSON body")
	}
	return nil
}
