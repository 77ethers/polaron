.PHONY: build test clean

build:
	$(MAKE) -C ../bindings/wasm all
	mkdir -p wasm
	cp ../bindings/wasm/src/index.mjs wasm/index.mjs
	cp ../bindings/wasm/dist/polaron.wasm wasm/polaron.wasm
	cp ../challenges/challenges.json wasm/challenges.json
	@echo "Playground bundle ready in playground/ (serve with: python3 -m http.server 8080)"

test:
	node test_challenges_verifier.mjs

clean:
	rm -rf wasm
