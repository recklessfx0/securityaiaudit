package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
	"path/filepath"
)

var db *sql.DB

func search(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	rows, err := db.Query(fmt.Sprintf("SELECT id, title FROM docs WHERE owner = '%s'", name))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	fmt.Fprintln(w, "ok")
}

func convert(w http.ResponseWriter, r *http.Request) {
	out, _ := exec.Command("sh", "-c", "convert "+r.FormValue("file")+" out.png").CombinedOutput()
	w.Write(out)
}

func download(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, filepath.Join("/srv/files", r.URL.Query().Get("f")))
}

func main() {
	http.HandleFunc("/search", search)
	http.HandleFunc("/convert", convert)
	http.HandleFunc("/download", download)
	http.ListenAndServe(":8080", nil)
}
