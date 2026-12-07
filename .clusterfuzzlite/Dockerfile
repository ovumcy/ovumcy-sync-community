FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:4b2678ce8b54d4a44f341b067ee3efe52ea67f924d15026913ac965bd16177a0
COPY . $SRC/ovumcy-sync-community
WORKDIR $SRC/ovumcy-sync-community
COPY .clusterfuzzlite/build.sh $SRC/
