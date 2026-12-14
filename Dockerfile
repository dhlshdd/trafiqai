
FROM node:22-bookworm-slim

WORKDIR /app

# Copy package files
COPY package*.json ./

# Install dependencies, including Vite
RUN npm install --include=dev

# Copy application source
COPY . .

# Build React application
RUN npm run build

# Production configuration
ENV NODE_ENV=production
ENV PORT=4000

EXPOSE 4000

# Start Node.js backend
CMD ["npm", "start"]
