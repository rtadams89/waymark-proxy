# PLATFORMS := darwin/amd64 darwin/arm64 freebsd/amd64 linux/386 linux/amd64 linux/arm linux/arm64 linux/mipsle windows/386 windows/amd64 windows/arm windows/arm64
PLATFORMS := linux/amd64 linux/386 linux/arm linux/arm64 linux/mipsle linux/riscv64 windows/amd64 freebsd/amd64 darwin/amd64
temp = $(subst /, ,$@)
os = $(word 1, $(temp))
arch = $(word 2, $(temp))

all:  clear_old $(PLATFORMS) fixwindows

binary: $(PLATFORMS)

clean:
	rm -rf ./dist/

$(PLATFORMS):
	@echo "Building $(os)/$(arch)"
	GOOS=$(os) GOARCH=$(arch) $(if $(filter linux/arm,$(os)/$(arch)),GOARM=6,) CGO_ENABLED="0" go build -o './dist/waymark_$(os)_$(arch)'  -ldflags "-s -w" -trimpath


fixwindows:
	-mv ./dist/waymark_windows_amd64 ./dist/waymark_windows_amd64.exe
#	-mv ./dist/waymark_windows_arm64 ./dist/waymark_windows_arm64.exe


clear_old:
	-rm -rf ./dist/
	-mkdir ./dist/
