package handler

import (
	"github.com/gin-gonic/gin"

	"resource-manager/internal/auth"
	"resource-manager/internal/config"
	"resource-manager/internal/store"
)

// Handler bundles HTTP handlers backed by SQLiteStore.
type Handler struct {
	store *store.SQLiteStore
}

// NewRouter constructs the Gin engine wiring public health and authenticated API routes.
func NewRouter(s *store.SQLiteStore, authCfg config.AuthConfig) *gin.Engine {
	r := gin.New()
	r.Use(gin.Recovery())
	if gin.Mode() != gin.TestMode {
		r.Use(gin.Logger())
	}

	h := &Handler{store: s}

	// Public liveness + SQLite connectivity endpoint.
	r.GET("/health", h.health)

	// Authenticated JSON REST API.
	api := r.Group("/api/v1")
	api.Use(auth.Middleware(authCfg))
	{
		resources := api.Group("/resources")
		resources.GET("", h.listResources)
		resources.GET("/:id", h.getResource)
		resources.POST("/:id/book", h.bookResource)
		resources.POST("/:id/release", h.releaseResource)

		adminOnly := resources.Group("")
		adminOnly.Use(auth.RequireAdmin())
		{
			adminOnly.POST("", h.createResource)
			adminOnly.PUT("/:id", h.updateResource)
			adminOnly.DELETE("/:id", h.deleteResource)
		}
	}

	return r
}
