FROM node:22-alpine
WORKDIR /opt/need
COPY LICENSE ./
COPY packages/js ./
RUN ln -s /opt/need/bin/need.js /usr/local/bin/need && chmod +x bin/need.js
WORKDIR /work
ENTRYPOINT ["need"]
CMD ["demo"]
