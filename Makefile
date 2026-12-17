all:
	$(MAKE) -C server
	$(MAKE) -C worker

server:
	$(MAKE) -C server

worker:
	$(MAKE) -C worker

run-server:
	$(MAKE) -C server run

run-worker:
	$(MAKE) -C worker run

frontend:
	$(MAKE) -C frontend

run-frontend:
	$(MAKE) -C frontend run

db-init:
	$(MAKE) -C database init

test:
	$(MAKE) -C tests

test-db:
	$(MAKE) -C tests db

test-server:
	$(MAKE) -C tests server

test-worker:
	$(MAKE) -C tests worker

test-frontend:
	$(MAKE) -C tests frontend

clean:
	rm -rf build

.PHONY: all server worker frontend run-server run-worker run-frontend db-init test test-db test-server test-worker test-frontend clean
