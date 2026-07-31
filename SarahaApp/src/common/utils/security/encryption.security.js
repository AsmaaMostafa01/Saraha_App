import crypto from "node:crypto";
import {
  ENC_SECRET_KEY,
  IV_LENGTH,
} from "../../../../config/config.service.js";

export const generateEncryption = async (plaintext) => {
  //secret key
  //   console.log(crypto.randomBytes(IV_LENGTH).toString("hex"));

  const iv = crypto.randomBytes(IV_LENGTH);

  const cipherIv = crypto.createCipheriv("aes-256-cbc", ENC_SECRET_KEY, iv);
  let encryptedData = cipherIv.update(plaintext, "utf-8", "hex");
  encryptedData += cipherIv.final("hex");

  return `${iv.toString("hex")}:${encryptedData}`;
};

export const generateDecryption = async (cipherText) => {
  const [iv, encryptedData] = cipherText.split(":") || [];
  const ivBinary = Buffer.from(iv, "hex");
  let decipherIv = crypto.createDecipheriv(
    "aes-256-cbc",
    ENC_SECRET_KEY,
    ivBinary,
  );
  let plaintext = decipherIv.update(encryptedData, "hex", "utf-8");
  plaintext += decipherIv.final("utf-8");
  console.log({ iv, encryptedData, ivBinary, plaintext });
  return plaintext;
};
