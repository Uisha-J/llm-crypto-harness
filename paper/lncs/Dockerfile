FROM pandoc/latex:latest
RUN tlmgr install llncs aliascnt && tlmgr path add
ENTRYPOINT ["sh", "-c"]
