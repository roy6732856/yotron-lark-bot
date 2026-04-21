FROM node:20-slim

# Install system dependencies
RUN apt-get update && apt-get install -y \
    curl \
    git \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy package files and install dependencies
COPY package*.json ./
RUN npm ci --omit=dev

# Copy source files
COPY index.mjs oauth.mjs ./

# Create data directory (for tokens.json)
RUN mkdir -p data

EXPOSE 3001

CMD ["node", "index.mjs"]
