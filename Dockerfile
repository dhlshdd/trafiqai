FROM node:24-bookworm-slim

WORKDIR /app

# Copy package files and install dependencies (including Vite for build)
COPY package*.json ./
RUN npm ci --include=dev || npm install --include=dev

# Copy application source
COPY . .

# Optional build-time Google OAuth Client ID for Vite
ARG VITE_GOOGLE_CLIENT_ID=""
ENV VITE_GOOGLE_CLIENT_ID=$VITE_GOOGLE_CLIENT_ID

# Build React application
RUN npm run build

# Production configuration
ENV NODE_ENV=production
ENV PORT=4000

EXPOSE 4000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:4000/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

# Start Node.js backend
CMD ["npm", "start"]
