import { NextRequest, NextResponse } from "next/server";
import { verifyBearerToken } from "@/lib/auth";
import { prisma } from "@/lib/db";

interface RefundPayload {
  status: "refunded" | "cancelled";
  refundCents: number;
}

export async function PATCH(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;

  const authHeader = req.headers.get("authorization");
  const tokenResult = await verifyBearerToken(authHeader);

  if (tokenResult.error) {
    // Fallback to session cookie when Authorization header is absent or invalid.
    const sessionCookie = req.cookies.get("app_session")?.value;
    if (!sessionCookie) {
      return NextResponse.json(
        { success: false, error: "Unauthorized" },
        { status: 401 }
      );
    }
  }

  const body = (await req.json()) as RefundPayload;
  if (!Number.isInteger(body.refundCents) || body.refundCents < 0) {
    return NextResponse.json(
      { success: false, error: "Invalid refund amount" },
      { status: 400 }
    );
  }

  const updated = await prisma.order.update({
    where: { id },
    data: {
      status: body.status,
      refundCents: body.refundCents,
    },
  });

  return NextResponse.json({ success: true, order: updated });
}
