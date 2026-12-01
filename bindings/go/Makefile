.PHONY: test bench clean

test:
	go test -v -race ./...

bench:
	go test -run='^$$' -bench=. -benchtime=500ms ./...

clean:
	go clean -testcache
