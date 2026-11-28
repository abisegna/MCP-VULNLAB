FROM node:24-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv python3-pip git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1

RUN git clone -q https://github.com/harishsg993010/damn-vulnerable-MCP-server /opt/dvmcp \
    && git -C /opt/dvmcp checkout -q 79734c19f5104cd11486c90926d245560f53befa
RUN pip install -q "mcp==1.28.0" uvicorn starlette httpx
RUN if [ -f /opt/dvmcp/requirements.txt ]; then pip install -q -r /opt/dvmcp/requirements.txt || true; fi \
    && pip install -q "mcp==1.28.0"
RUN npm install -q --prefix /opt/ref @modelcontextprotocol/server-filesystem@1.0.0 @modelcontextprotocol/server-memory@1.0.0 \
    @modelcontextprotocol/server-sequential-thinking@1.0.0 @modelcontextprotocol/server-everything@1.0.0

RUN git clone -q https://github.com/Sahilo6/redcell /opt/redcell && git -C /opt/redcell checkout -q c033c02e80912a1e74490f3d388b666ebb66275c \
    && (pip install -q -e /opt/redcell || pip install -q -r /opt/redcell/requirements.txt || true)
RUN git clone -q https://github.com/Teycir/Mcpwn /opt/mcpwn && git -C /opt/mcpwn checkout -q 2efd0273e71ccd285f398221189f59c5e4078feb \
    && (pip install -q -r /opt/mcpwn/requirements.txt || true)
RUN git clone -q https://github.com/SaravanaGuhan/mcp-guard /opt/mcp-guard && git -C /opt/mcp-guard checkout -q e782de38d98219047c4dab3232395d8636c678c3 \
    && pip install -q /opt/mcp-guard
RUN pip install -q "mcp-fuzzer==0.7.0" && pip install -q "mcp==1.28.0"

COPY dvmcp_stdio.py /opt/dvmcp_stdio.py

USER node
WORKDIR /work
