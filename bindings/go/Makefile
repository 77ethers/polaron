.PHONY: test bench clean

test:
	$(MAKE) -C ../../c libpolaron.a
	go test -v -race ./...

bench:
	$(MAKE) -C ../../c libpolaron.a
	go test -run='^$$' -bench=. -benchtime=500ms ./...

clean:
	go clean -testcache
