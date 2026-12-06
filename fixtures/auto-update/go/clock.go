package clock

import (
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Timestamp represents the time at which the service accepted a request.
func Timestamp(at time.Time) int64 {
	return jwt.NewNumericDate(at).Unix()
}
