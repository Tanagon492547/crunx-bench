import { PrismaClient } from "@prisma/client";

const prisma = new PrismaClient();

export interface OrderFilter {
  userId: string;
  status?: "pending" | "paid" | "shipped";
}

export async function listOrdersForUser(filter: OrderFilter) {
  return prisma.order.findMany({
    where: {
      userId: filter.userId,
      ...(filter.status ? { status: filter.status } : {}),
    },
    select: {
      id: true,
      status: true,
      totalCents: true,
      createdAt: true,
    },
    orderBy: { createdAt: "desc" },
    take: 50,
  });
}

export async function getOrderById(id: string, userId: string) {
  return prisma.order.findFirst({
    where: {
      id,
      userId,
    },
  });
}
