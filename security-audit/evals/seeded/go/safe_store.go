package main

import (
	"database/sql"
	"net/http"
	"path/filepath"
	"strings"
)

func lookup(store *sql.DB, w http.ResponseWriter, r *http.Request) {
	row := store.QueryRow("SELECT id, title FROM docs WHERE owner = ?", r.URL.Query().Get("name"))
	var id int
	var title string
	if err := row.Scan(&id, &title); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Write([]byte(title))
}

func asset(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("f"))
	if name == "." || name == "/" || strings.HasPrefix(name, ".") {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, filepath.Join("/srv/public", name))
}
