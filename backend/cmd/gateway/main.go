package main

import (
	"net/http"

	"liveplatform/internal/gateway"
	"liveplatform/internal/shared"
)

func main() {
	mux := http.NewServeMux()
	gateway.New().Register(mux)
	shared.ListenAndServe("gateway", mux)
}
