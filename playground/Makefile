.PHONY: build clean

build:
	$(MAKE) -C ../bindings/wasm all
	mkdir -p wasm
	cp ../bindings/wasm/src/index.mjs wasm/index.mjs
	cp ../bindings/wasm/dist/polaron.wasm wasm/polaron.wasm
	@echo "Playground bundle ready in playground/ (serve with: python3 -m http.server 8080)"

clean:
	rm -rf wasm
