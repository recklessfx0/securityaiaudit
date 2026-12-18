"use server";

import { revalidatePath } from "next/cache";
import { db } from "@/lib/db";

export async function deleteAccount(formData: FormData) {
  const id = String(formData.get("id"));
  await db.user.delete({ where: { id } });
  revalidatePath("/admin");
}
