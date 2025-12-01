import { Injectable, OnModuleInit, OnModuleDestroy } from '@nestjs/common';
import { PrismaClient } from '@prisma/client';
import { PrismaNeon } from '@prisma/adapter-neon';
import * as dotenv from 'dotenv';
dotenv.config();

@Injectable()
export class PrismaService extends PrismaClient implements OnModuleInit, OnModuleDestroy {
  constructor() {
    const adapter = new PrismaNeon({
      connectionString: process.env.DATABASE_URL!,
    });
    super({ adapter });
  }

  async onModuleInit() {
    try {
      await this.$connect();
      console.log('✅ Connected to the database successfully!');
    } catch (error) {
      console.error('❌ Failed to connect to the database:', error);
      process.exit(1); // exit if DB connection fails
    }
  }

  async onModuleDestroy() {
    try {
      await this.$disconnect();
      console.log('Database disconnected');
    } catch (error) {
      console.error('Error disconnecting database:', error);
    }
  }
}
