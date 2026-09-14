# Build stage
FROM node:24-alpine AS builder

# Set working directory
WORKDIR /app

# Copy package files
COPY package*.json ./

# Install dependencies
RUN npm ci

# Copy source code
COPY . .

# Build the application
RUN npm run build

# Production stage
FROM node:24-alpine AS production

# Update all alpine linux packages
RUN apk update && apk upgrade --available

# Update preinstalled npm packages
RUN npm install -g --force npm corepack

# Create a non-root user
RUN addgroup -S appgroup && adduser -S appuser -G appgroup

# Set working directory
WORKDIR /app

# Copy package files
COPY package*.json ./

# Install production dependencies only
RUN npm ci --omit=dev

# Remove npm/corepack — not needed at runtime (only `node dist/...js` runs
# below), and removing them drops npm's own vendored deps (tar, pacote,
# sigstore, ip-address, ...) from the final image instead of chasing their
# CVEs one by one.
RUN npm uninstall -g corepack \
  && rm -rf /usr/local/lib/node_modules/npm \
  && rm -f /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack

# Copy built application from builder stage
COPY --from=builder /app/dist ./dist

# Create logs directory
RUN mkdir logs
RUN chown -R appuser:appgroup logs

# Set environment variables
ENV NODE_ENV=production
ENV PORT=8080

# Expose the port
EXPOSE 8080

# Switch to non-root user
USER appuser

# Start the application
CMD ["node", "dist/ewegen-bff-service.js"]

# Development stage
FROM node:24-alpine AS development

# Update all alpine linux packages
RUN apk update && apk upgrade --available

# Update preinstalled npm packages
RUN npm install -g --force npm corepack

# Set working directory
WORKDIR /app

# Copy package files
COPY package*.json ./

# Install all dependencies (including dev dependencies)
RUN npm ci

# Copy source code
COPY . .

# Set environment variables
ENV NODE_ENV=development
ENV PORT=8080

# Expose the port
EXPOSE 8080

# Start the application in development mode
CMD ["npm", "run", "dev"]
