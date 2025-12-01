import * as dotenv from 'dotenv';
dotenv.config();
import path from "path";
import { defineConfig, env } from "@prisma/config";

export default defineConfig({
  schema: path.join(__dirname, "prisma/schema.prisma"),
  datasource: {
    url: env("DATABASE_URL"),
  },
});
