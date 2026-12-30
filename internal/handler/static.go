package handler

import (
	"embed"
	"net/http"

	"github.com/gin-gonic/gin"
)

//go:embed static/icons/*.svg
var staticIconsFS embed.FS

var allowedIcons = map[string]string{
	"site.svg":              "static/icons/site.svg",
	"user.svg":              "static/icons/user.svg",
	"admin.svg":             "static/icons/admin.svg",
	"device-laptop.svg":     "static/icons/device-laptop.svg",
	"device-smartphone.svg": "static/icons/device-smartphone.svg",
	"device-chip.svg":       "static/icons/device-chip.svg",
	"device-gear.svg":       "static/icons/device-gear.svg",
}

func (h *Handler) serveFavicon(c *gin.Context) {
	h.serveEmbeddedIcon(c, "site.svg")
}

func (h *Handler) serveStaticIcon(c *gin.Context) {
	h.serveEmbeddedIcon(c, c.Param("name"))
}

func (h *Handler) serveEmbeddedIcon(c *gin.Context, name string) {
	path, ok := allowedIcons[name]
	if !ok {
		c.Data(http.StatusNotFound, "text/plain; charset=utf-8", []byte("not found\n"))
		return
	}

	data, err := staticIconsFS.ReadFile(path)
	if err != nil {
		c.Data(http.StatusInternalServerError, "text/plain; charset=utf-8", []byte("failed to load icon\n"))
		return
	}

	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Cache-Control", "public, max-age=3600")
	c.Data(http.StatusOK, "image/svg+xml; charset=utf-8", data)
}
