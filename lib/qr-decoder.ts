import jsQR from "jsqr";

const MAX_QR_IMAGE_BYTES = 5 * 1024 * 1024;
const MAX_CANVAS_DIM = 1200;

export async function decodeQrFromImageFile(file: File): Promise<string> {
  if (!file.type.startsWith("image/")) {
    throw new Error("Please select a PNG, JPG, or WebP image containing a QR code.");
  }
  if (file.size > MAX_QR_IMAGE_BYTES) {
    throw new Error("Image is too large (max 5 MB).");
  }

  const objectUrl = URL.createObjectURL(file);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("Could not read the selected image."));
      el.src = objectUrl;
    });

    const scale = Math.min(1, MAX_CANVAS_DIM / Math.max(img.width, img.height));
    const width = Math.max(1, Math.round(img.width * scale));
    const height = Math.max(1, Math.round(img.height * scale));

    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      throw new Error("Browser canvas is unavailable for QR decoding.");
    }

    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, width, height);
    ctx.drawImage(img, 0, 0, width, height);

    const imageData = ctx.getImageData(0, 0, width, height);
    const decoded = jsQR(imageData.data, imageData.width, imageData.height, {
      inversionAttempts: "attemptBoth",
    });

    if (!decoded?.data?.trim()) {
      throw new Error(
        "No readable QR code was found in that image. Try a clearer crop of the QR code."
      );
    }

    return decoded.data.trim();
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}
