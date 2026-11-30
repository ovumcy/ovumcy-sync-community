FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:91f4811931acea00f0bdfbb89c7f99acb54fad48068b2792a196bc34fb0b2dbd
COPY . $SRC/ovumcy-sync-community
WORKDIR $SRC/ovumcy-sync-community
COPY .clusterfuzzlite/build.sh $SRC/
