// Simple Resource Manager
// Copyright (C) 2026  Andrej Zacharevicz
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package handler

import (
	"github.com/gin-gonic/gin"

	"resource-manager/internal/auth"
	"resource-manager/internal/store"
)

// Handler bundles HTTP handlers backed by SQLiteStore and stateless JWT TokenManager.
type Handler struct {
	store  *store.SQLiteStore
	tokens *auth.TokenManager
}

// NewRouter constructs the Gin engine wiring public health/login/token routes,
// cookie-JWT protected HTML Web UI routes, and Bearer-JWT protected JSON REST API routes.
func NewRouter(s *store.SQLiteStore, tm *auth.TokenManager) *gin.Engine {
	r := gin.New()
	r.Use(gin.Recovery())
	if gin.Mode() != gin.TestMode {
		r.Use(gin.Logger())
	}

	h := &Handler{
		store:  s,
		tokens: tm,
	}
	webAuth := auth.WebMiddleware(tm)
	apiAuth := auth.APIMiddleware(tm)
	requireAdmin := auth.RequireAdmin()

	// Public endpoints.
	r.GET("/health", h.health)
	r.GET("/favicon.svg", h.serveFavicon)
	r.GET("/static/icons/:name", h.serveStaticIcon)
	r.GET("/login", h.webLoginPage)
	r.POST("/login", h.webLoginSubmit)
	r.POST("/api/v1/auth/login", h.apiLogin)
	r.POST("/api/v1/auth/refresh", h.apiRefresh)

	// Authenticated server-rendered HTML Web UI (HttpOnly JWT cookies + sliding renewal).
	web := r.Group("")
	web.Use(webAuth)
	{
		web.GET("/", h.webIndex)
		web.POST("/ui/logout", h.webLogout)

		ui := web.Group("/ui/resources")
		ui.POST("/:id/book", h.webBookResource)
		ui.POST("/:id/release", h.webReleaseResource)

		uiAdmin := ui.Group("")
		uiAdmin.Use(requireAdmin)
		{
			uiAdmin.POST("", h.webCreateResource)
			uiAdmin.POST("/:id/edit", h.webUpdateResource)
			uiAdmin.POST("/:id/delete", h.webDeleteResource)
		}
	}

	// Authenticated JSON REST API (Authorization: Bearer <access_token>).
	api := r.Group("/api/v1")
	api.Use(apiAuth)
	{
		resources := api.Group("/resources")
		resources.GET("", h.listResources)
		resources.GET("/:id", h.getResource)
		resources.POST("/:id/book", h.bookResource)
		resources.POST("/:id/release", h.releaseResource)

		adminOnly := resources.Group("")
		adminOnly.Use(requireAdmin)
		{
			adminOnly.POST("", h.createResource)
			adminOnly.PUT("/:id", h.updateResource)
			adminOnly.DELETE("/:id", h.deleteResource)
		}
	}

	return r
}
