
FROM node:22-bookworm-slim

WORKDIR /app

# Copy package files
COPY package*.json ./

# Install all dependencies, including Vite
RUN npm install

# Copy project source
COPY . .

# Build frontend
RUN npm run build

# Production environment
ENV NODE_ENV=production
ENV PORT=4000

EXPOSE 4000

# Start backend
CMD ["npm", "start"]
