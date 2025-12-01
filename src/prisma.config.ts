import "dotenv/config";
import path from "node:path";
import { defineConfig, env } from "prisma/config";

export default defineConfig({
    engine: "classic",                         // **engine** field is required**
    schema: path.join("prisma", "schema.prisma"),
    datasource: {
        url: env("DATABASE_URL"),

    },

});
