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
	"bytes"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"resource-manager/internal/auth"
	"resource-manager/internal/duration"
	"resource-manager/internal/model"
	"resource-manager/internal/store"
)

//go:embed templates/index.html templates/login.html
var templateFS embed.FS

var (
	indexTemplate = template.Must(template.ParseFS(templateFS, "templates/index.html"))
	loginTemplate = template.Must(template.ParseFS(templateFS, "templates/login.html"))
)

type webResourceView struct {
	Resource             model.Resource
	IconFile             string
	IconLabel            string
	BookedUntilFormatted string
	Remaining            string
	CanRelease           bool
	IsForceRelease       bool
}

type webPageData struct {
	Principal   auth.Principal
	IsAdmin     bool
	Resources   []webResourceView
	IconOptions []model.DeviceIconOption
	DefaultIcon model.DeviceIcon
	FlashMsg    string
	FlashErr    string
}

type loginPageData struct {
	FlashMsg string
	FlashErr string
}

func (h *Handler) webLoginPage(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if _, ok := auth.ResolveWebPrincipal(c, h.tokens); ok {
		c.Redirect(http.StatusSeeOther, "/")
		return
	}

	data := loginPageData{
		FlashMsg: strings.TrimSpace(c.Query("msg")),
		FlashErr: strings.TrimSpace(c.Query("err")),
	}
	var buf bytes.Buffer
	if err := loginTemplate.Execute(&buf, data); err != nil {
		c.Data(http.StatusInternalServerError, "text/plain; charset=utf-8", []byte("failed to render login page\n"))
		return
	}
	c.Data(http.StatusOK, "text/html; charset=utf-8", buf.Bytes())
}

func (h *Handler) webLoginSubmit(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	username := c.PostForm("username")
	password := c.PostForm("password")

	principal, ok := h.tokens.Authenticate(username, password)
	if !ok {
		c.Redirect(http.StatusSeeOther, "/login?err="+url.QueryEscape("invalid username or password"))
		return
	}

	pair, err := h.tokens.IssueTokenPair(principal)
	if err != nil {
		c.Redirect(http.StatusSeeOther, "/login?err="+url.QueryEscape("failed to issue session tokens"))
		return
	}

	auth.SetAuthCookies(c, pair)
	c.Redirect(http.StatusSeeOther, "/")
}

func (h *Handler) webLogout(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	auth.ClearAuthCookies(c)
	c.Redirect(http.StatusSeeOther, "/login?msg="+url.QueryEscape("Signed out"))
}

func (h *Handler) webIndex(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	principal, ok := auth.FromContext(c)
	if !ok {
		c.Data(http.StatusUnauthorized, "text/plain; charset=utf-8", []byte("unauthorized\n"))
		return
	}

	resources, err := h.store.List(c.Request.Context())
	if err != nil {
		c.Data(http.StatusInternalServerError, "text/plain; charset=utf-8", []byte("failed to load resources\n"))
		return
	}

	now := h.store.Now()
	isAdmin := principal.Role == auth.RoleAdmin
	views := make([]webResourceView, 0, len(resources))
	for _, r := range resources {
		iconMeta := model.DeviceIconMeta(r.Icon)
		v := webResourceView{
			Resource:  r,
			IconFile:  iconMeta.File,
			IconLabel: iconMeta.Label,
		}
		if r.State == model.StateBooked && r.Booking != nil {
			v.BookedUntilFormatted = r.Booking.BookedUntil.UTC().Format(time.RFC3339)
			rem := r.Booking.BookedUntil.Sub(now)
			if rem < 0 {
				rem = 0
			}
			v.Remaining = rem.Truncate(time.Second).String()
			isOwner := r.Booking.BookedBy == principal.Username
			v.CanRelease = isAdmin || isOwner
			v.IsForceRelease = isAdmin && !isOwner
		}
		views = append(views, v)
	}

	data := webPageData{
		Principal:   principal,
		IsAdmin:     isAdmin,
		Resources:   views,
		IconOptions: model.DeviceIconOptions(),
		DefaultIcon: model.DefaultDeviceIcon,
		FlashMsg:    strings.TrimSpace(c.Query("msg")),
		FlashErr:    strings.TrimSpace(c.Query("err")),
	}

	var buf bytes.Buffer
	if err := indexTemplate.Execute(&buf, data); err != nil {
		c.Data(http.StatusInternalServerError, "text/plain; charset=utf-8", []byte("failed to render page\n"))
		return
	}
	c.Data(http.StatusOK, "text/html; charset=utf-8", buf.Bytes())
}

func (h *Handler) webCreateResource(c *gin.Context) {
	name := strings.TrimSpace(c.PostForm("name"))
	description := c.PostForm("description")
	if name == "" {
		redirectFlashErr(c, "name must not be empty")
		return
	}

	created, err := h.store.Create(c.Request.Context(), name, description, model.DeviceIcon(c.PostForm("icon")))
	if err != nil {
		redirectStoreErr(c, err)
		return
	}
	redirectFlashMsg(c, fmt.Sprintf("Created resource %q", created.Name))
}

func (h *Handler) webUpdateResource(c *gin.Context) {
	id, err := parseResourceID(c.Param("id"))
	if err != nil {
		redirectFlashErr(c, err.Error())
		return
	}

	name := strings.TrimSpace(c.PostForm("name"))
	description := c.PostForm("description")
	if name == "" {
		redirectFlashErr(c, "name must not be empty")
		return
	}

	updated, err := h.store.Update(c.Request.Context(), id, name, description, model.DeviceIcon(c.PostForm("icon")))
	if err != nil {
		redirectStoreErr(c, err)
		return
	}
	redirectFlashMsg(c, fmt.Sprintf("Updated resource %q", updated.Name))
}

func (h *Handler) webDeleteResource(c *gin.Context) {
	id, err := parseResourceID(c.Param("id"))
	if err != nil {
		redirectFlashErr(c, err.Error())
		return
	}

	if err := h.store.Delete(c.Request.Context(), id); err != nil {
		redirectStoreErr(c, err)
		return
	}
	redirectFlashMsg(c, "Deleted resource")
}

func (h *Handler) webBookResource(c *gin.Context) {
	id, err := parseResourceID(c.Param("id"))
	if err != nil {
		redirectFlashErr(c, err.Error())
		return
	}

	rawDur := strings.TrimSpace(c.PostForm("duration"))
	parsedDur, err := duration.Parse(rawDur)
	if err != nil {
		redirectFlashErr(c, err.Error())
		return
	}

	principal, ok := auth.FromContext(c)
	if !ok {
		c.Data(http.StatusUnauthorized, "text/plain; charset=utf-8", []byte("unauthorized\n"))
		return
	}

	booked, err := h.store.Book(c.Request.Context(), id, principal.Username, rawDur, parsedDur)
	if err != nil {
		redirectStoreErr(c, err)
		return
	}
	redirectFlashMsg(c, fmt.Sprintf("Booked %q for %s", booked.Name, rawDur))
}

func (h *Handler) webReleaseResource(c *gin.Context) {
	id, err := parseResourceID(c.Param("id"))
	if err != nil {
		redirectFlashErr(c, err.Error())
		return
	}

	principal, ok := auth.FromContext(c)
	if !ok {
		c.Data(http.StatusUnauthorized, "text/plain; charset=utf-8", []byte("unauthorized\n"))
		return
	}

	released, err := h.store.Release(c.Request.Context(), id, principal.Username, principal.Role == auth.RoleAdmin)
	if err != nil {
		if errors.Is(err, store.ErrForbidden) {
			c.Data(http.StatusForbidden, "text/plain; charset=utf-8", []byte("forbidden: you can only release your own booking\n"))
			return
		}
		redirectStoreErr(c, err)
		return
	}
	redirectFlashMsg(c, fmt.Sprintf("Released %q", released.Name))
}

func redirectFlashMsg(c *gin.Context, msg string) {
	c.Redirect(http.StatusSeeOther, "/?msg="+url.QueryEscape(msg))
}

func redirectFlashErr(c *gin.Context, msg string) {
	c.Redirect(http.StatusSeeOther, "/?err="+url.QueryEscape(msg))
}

func redirectStoreErr(c *gin.Context, err error) {
	switch {
	case errors.Is(err, store.ErrInvalidInput),
		errors.Is(err, store.ErrNotFound),
		errors.Is(err, store.ErrConflict),
		errors.Is(err, store.ErrResourceBooked),
		errors.Is(err, store.ErrNotBooked):
		redirectFlashErr(c, err.Error())
	default:
		redirectFlashErr(c, "internal server error")
	}
}
