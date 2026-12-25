CC = gcc
CFLAGS = -O2 -Wall

all: hello

hello: hello.c
	$(CC) $(CFLAGS) -o hello hello.c

run: hello
	./hello

clean:
	rm -f hello

.PHONY: all run clean
