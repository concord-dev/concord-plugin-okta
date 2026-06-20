BIN := bin/concord-plugin-okta
VERSION ?= v0.1.0
INSTALL_DIR := $(HOME)/.concord/plugins/okta/$(VERSION)

.PHONY: build install clean

build:
	go build -o $(BIN) ./cmd/concord-plugin-okta

install: build
	mkdir -p $(INSTALL_DIR)
	cp $(BIN) $(INSTALL_DIR)/concord-plugin-okta

clean:
	rm -rf bin
