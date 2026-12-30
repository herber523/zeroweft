FROM gcr.io/oss-fuzz-base/base-builder-rust
RUN git clone --depth 1 https://github.com/herber523/zeroweft.git zeroweft
WORKDIR zeroweft
COPY build.sh $SRC/
