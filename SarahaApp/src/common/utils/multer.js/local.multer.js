import multer, { diskStorage } from "multer";
import { resolve } from "node:path";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync } from "node:fs";
import { fileFilter } from "./validation.multer.js";

export const localFileUpload = ({
  customPath = "general",
  vaildation = [],
  maxSize = 5,
} = {}) => {
  const storage = diskStorage({
    destination: function (req, file, cb) {
      const fullPath = resolve(`../uploads/${customPath}`);
      if (!existsSync(fullPath)) {
        mkdirSync(fullPath, { recursive: true });
      }
      cb(null, fullPath);
    },
    filename: function (req, file, cb) {
      //add prefix before image name using random value
      const uniqueFileName = randomUUID() + "_" + file.originalname;
      file.finalPath = `uploads/${customPath}/${uniqueFileName}`;
      cb(null, uniqueFileName);
    },
  });
  return multer({
    fileFilter: fileFilter(vaildation),
    storage,
    limits: { fileSize: maxSize * 1024 * 1024 },
  });
};
