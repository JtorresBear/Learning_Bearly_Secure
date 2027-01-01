//lint:file-ignore U1000 Some code in this file is used later

package httpserver

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/bootdotdev/learn-web-security/internal/httpx"
	"github.com/bootdotdev/learn-web-security/internal/logging"
	"github.com/bootdotdev/learn-web-security/internal/templates"
)

type middleware func(http.Handler) http.Handler

func applyNoStiff(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		responseWriter.Header().Set("X-Content-Type-Options", "nosniff")

		handler.ServeHTTP(responseWriter, request)
	})

}

func securityHeaders(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		nonce := httpx.CSPNonce(request.Context())
		CSP := fmt.Sprintf("default-src 'self'; script-src 'self' 'nonce-%v'; style-src 'self'; img-src 'self' data:; frame-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self';frame-ancestors 'self'", nonce)
		responseWriter.Header().Set("Content-Security-Policy", CSP)
		responseWriter.Header().Set("X-Frame-Options", "SAMEORIGIN")
		responseWriter.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		responseWriter.Header().Set("X-Content-Type-Options", "nosniff")
		responseWriter.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		responseWriter.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		responseWriter.Header().Set("Origin-Agent-Cluster", "?1")
		responseWriter.Header().Set("X-DNS-Prefetch-Control", "off")
		responseWriter.Header().Set("X-Download-Options", "noopen")
		responseWriter.Header().Set("X-Permitted-Cross-Domain-Policies", "none")
		responseWriter.Header().Set("X-XSS-Protection", "0")
		handler.ServeHTTP(responseWriter, request)
	})
}

func applyMiddleware(handler http.Handler, middlewareChain ...middleware) http.Handler {
	for _, currentMiddleware := range slices.Backward(middlewareChain) {
		handler = currentMiddleware(handler)
	}
	return handler
}

func cspNonce(next http.Handler) http.Handler {
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		nonceBytes := make([]byte, 16)
		if _, err := rand.Read(nonceBytes); err != nil {
			http.Error(responseWriter, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		nonce := base64.StdEncoding.EncodeToString(nonceBytes)
		request = request.WithContext(httpx.WithCSPNonce(request.Context(), nonce))
		next.ServeHTTP(responseWriter, request)
	})
}

func sameOriginOnly(trustedOrigin string, renderer *templates.Renderer) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
			if request.Method == http.MethodPost {
				if request.Header.Get("Origin") != "" {
					if request.Header.Get("Origin") != trustedOrigin {
						if err := httpx.RespondWithErrorPage(responseWriter, renderer, http.StatusForbidden, "untrusted origin", "Untrusted origin"); err != nil {
							http.Error(responseWriter, http.StatusText(http.StatusForbidden), http.StatusForbidden)
						}
						return
					}
				} else if request.Header.Get("Referer") != "" {
					parsedReferer, err := url.Parse(request.Header.Get("Referer"))
					if err != nil {
						if err := httpx.RespondWithErrorPage(responseWriter, renderer, http.StatusForbidden, "untrusted origin", "Untrusted origin"); err != nil {
							http.Error(responseWriter, http.StatusText(http.StatusForbidden), http.StatusForbidden)
						}
						return
					}
					builtReferer := parsedReferer.Scheme + "://" + parsedReferer.Host
					if parsedReferer.Scheme == "" || parsedReferer.Host == "" || builtReferer != trustedOrigin {
						if err := httpx.RespondWithErrorPage(responseWriter, renderer, http.StatusForbidden, "untrusted origin", "Untrusted origin"); err != nil {
							http.Error(responseWriter, http.StatusText(http.StatusForbidden), http.StatusForbidden)
						}
						return
					}
				} else {
					if err := httpx.RespondWithErrorPage(responseWriter, renderer, http.StatusForbidden, "untrusted origin", "Untrusted origin"); err != nil {
						http.Error(responseWriter, http.StatusText(http.StatusForbidden), http.StatusForbidden)
					}
					return
				}
			}
			next.ServeHTTP(responseWriter, request)
		})
	}
}

func recoverPanics(logger *logging.Logger, renderer *templates.Renderer) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
			defer func() {
				if recovered := recover(); recovered != nil {
					_ = logger.Event("unhandled_error", map[string]any{
						"method":  request.Method,
						"path":    request.URL.Path,
						"message": fmt.Sprint(recovered),
					})
					if err := httpx.RespondWithErrorPage(responseWriter, renderer, http.StatusInternalServerError, "Unhandled Error", fmt.Sprint(recovered)); err != nil {
						http.Error(responseWriter, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					}
				}
			}()
			next.ServeHTTP(responseWriter, request)
		})
	}
}

func LoadShedder(maxConcurrent int, retryAfterSeconds int) func(http.Handler) http.Handler {
	if maxConcurrent <= 0 {
		panic("Max-Concurrent must be greater than 0")
	}
	if retryAfterSeconds <= 0 {
		panic("Max-Concurrent must be greater than 0")
	}
	sharedChan := make(chan struct{}, maxConcurrent)

	return func(next http.Handler) http.Handler {

		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-In-Flight-Limit", fmt.Sprintf("%v", maxConcurrent))
			select {
			case sharedChan <- struct{}{}:
				defer func() {
					<-sharedChan
				}()
			default:
				w.Header().Set("Retry-After", fmt.Sprintf("%v", retryAfterSeconds))
				httpx.RespondWithJSON(w, 503, map[string]any{"error": "Service is at capacity"})
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func SearchThrottle(renderer *templates.Renderer) func(http.Handler) http.Handler {
	return fixedWindowRateLimiter(rateLimitOptions{
		window:  time.Second,
		maximum: 5,
		key:     func(*http.Request) string { return "search" },
		onLimit: func(w http.ResponseWriter, _ *http.Request, _ rateLimitState) {
			err := httpx.RespondWithErrorPage(w, renderer, http.StatusTooManyRequests, "Search Is Busy", "Try again shortly.")
			if err != nil {
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
		},
	})
}

type rateLimitCounter struct {
	count   int
	resetAt time.Time
}

type rateLimitOptions struct {
	window  time.Duration
	maximum int
	key     func(*http.Request) string
	onLimit func(http.ResponseWriter, *http.Request, rateLimitState)
	now     func() time.Time
}

type rateLimitState struct {
	limit             int
	remaining         int
	resetAt           time.Time
	retryAfterSeconds int
}

type fixedWindowLimiter struct {
	options       rateLimitOptions
	counters      map[string]rateLimitCounter
	countersMutex sync.Mutex
	nextSweepAt   time.Time
}

func newFixedWindowLimiter(options rateLimitOptions) *fixedWindowLimiter {
	validateRateLimitOptions(options)
	if options.now == nil {
		options.now = time.Now
	}
	if options.key == nil {
		options.key = clientIPKey
	}
	return &fixedWindowLimiter{
		options:     options,
		counters:    make(map[string]rateLimitCounter),
		nextSweepAt: options.now().Add(options.window),
	}
}

func validateRateLimitOptions(options rateLimitOptions) {
	if options.window <= 0 {
		panic("rate-limit window must be positive")
	}
	if options.maximum <= 0 {
		panic("rate-limit maximum must be positive")
	}
}

func (limiter *fixedWindowLimiter) consume(request *http.Request) (rateLimitState, bool) {
	now := limiter.options.now()
	key := limiter.options.key(request)

	limiter.countersMutex.Lock()
	defer limiter.countersMutex.Unlock()
	limiter.sweepExpiredCounters(now)

	counter, exists := limiter.counters[key]
	if !exists || !now.Before(counter.resetAt) {
		counter = rateLimitCounter{resetAt: now.Add(limiter.options.window)}
	}
	retryAfterSeconds := max(1, int(math.Ceil(counter.resetAt.Sub(now).Seconds())))
	if counter.count >= limiter.options.maximum {
		return rateLimitState{
			limit:             limiter.options.maximum,
			remaining:         0,
			resetAt:           counter.resetAt,
			retryAfterSeconds: retryAfterSeconds,
		}, true
	}

	counter.count++
	limiter.counters[key] = counter
	return rateLimitState{
		limit:             limiter.options.maximum,
		remaining:         limiter.options.maximum - counter.count,
		resetAt:           counter.resetAt,
		retryAfterSeconds: retryAfterSeconds,
	}, false
}

func (limiter *fixedWindowLimiter) sweepExpiredCounters(now time.Time) {
	if now.Before(limiter.nextSweepAt) {
		return
	}
	for counterKey, counter := range limiter.counters {
		if !now.Before(counter.resetAt) {
			delete(limiter.counters, counterKey)
		}
	}
	limiter.nextSweepAt = now.Add(limiter.options.window)
}

func (limiter *fixedWindowLimiter) reject(responseWriter http.ResponseWriter, request *http.Request, state rateLimitState) {
	setRateLimitHeaders(responseWriter, state)
	responseWriter.Header().Set("Retry-After", strconv.Itoa(state.retryAfterSeconds))
	if limiter.options.onLimit != nil {
		limiter.options.onLimit(responseWriter, request, state)
		return
	}
	httpx.RespondWithJSON(responseWriter, http.StatusTooManyRequests, map[string]string{"error": "Too many requests"})
}

func fixedWindowRateLimiter(options rateLimitOptions) middleware {
	windowLimiter := newFixedWindowLimiter(options)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			limitState, rateLimited := windowLimiter.consume(r)
			if rateLimited {
				windowLimiter.reject(w, r, limitState)
				return
			}
			setRateLimitHeaders(w, limitState)
			next.ServeHTTP(w, r)
		})
	}
}

func setRateLimitHeaders(responseWriter http.ResponseWriter, state rateLimitState) {
	responseWriter.Header().Set("RateLimit-Limit", strconv.Itoa(state.limit))
	responseWriter.Header().Set("RateLimit-Remaining", strconv.Itoa(state.remaining))
	responseWriter.Header().Set("RateLimit-Reset", strconv.FormatInt(state.resetAt.Unix()+boolToInt64(state.resetAt.Nanosecond() > 0), 10))
}

func clientIPKey(request *http.Request) string {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	if request.RemoteAddr != "" {
		return request.RemoteAddr
	}
	return "unknown"
}

func clientIPKeyWithTrustedProxies(trustedProxyHops int) func(*http.Request) string {
	return func(request *http.Request) string {
		if trustedProxyHops > 0 {
			forwardedAddresses := strings.Split(request.Header.Get("X-Forwarded-For"), ",")
			selectedIndex := len(forwardedAddresses) - trustedProxyHops
			if selectedIndex >= 0 && selectedIndex < len(forwardedAddresses) {
				if selectedAddress := strings.TrimSpace(forwardedAddresses[selectedIndex]); selectedAddress != "" {
					return selectedAddress
				}
			}
		}
		return clientIPKey(request)
	}
}

func boolToInt64(value bool) int64 {
	if value {
		return 1
	}
	return 0
}

func requestIdGeneration(next http.Handler) http.Handler {
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		newUUID := uuid.NewV4()
		responseWriter.Header().Set("X-Request-ID", newUUID.String())
		ctx := request.Context()
		ctx = context.WithValue(ctx, "requestID", newUUID)
		request = request.WithContext(ctx)
		next.ServeHTTP(responseWriter, request)
	})
}
