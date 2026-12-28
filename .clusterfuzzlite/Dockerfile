FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:8c2efe0626c46a094ff31a9f2764e535dd0e46c7c7e1243ec120ed1cd62b235a
COPY . $SRC/ovumcy-sync-community
WORKDIR $SRC/ovumcy-sync-community
COPY .clusterfuzzlite/build.sh $SRC/
