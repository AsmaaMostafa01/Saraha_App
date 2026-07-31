import { port } from "../config/config.service.js";
import { globalErrorHandling } from "./common/utils/index.js";
import { connectDB, connectRedis } from "./DB/index.js";
import { authRouter, userRouter } from "./modules/index.js";
import express from "express";
import cors from "cors";
import { resolve } from "node:path";
import { get, set, update } from "./common/services/index.js";

async function bootstrap() {
  const app = express();
  //convert buffer data
  app.use(cors(), express.json());
  app.use("/uploads", express.static(resolve("../uploads")));

  //DB connection
  await connectDB();
  await connectRedis();

  await set({ key: "name", value: { userName: "Asmaa" }, ttl: 50 });
  await set({ key: "gender", value: "female" });
  await update({ key: "gender", value: "male" });
  console.log(await get("name"));

  //application routing
  app.get("/", (req, res) => res.send("Hello World!"));
  app.use("/auth", authRouter);
  app.use("/user", userRouter);

  //invalid routing
  app.use("{/*dummy}", (req, res) => {
    return res.status(404).json({ message: "Invalid application routing" });
  });
  //error handling
  app.use(globalErrorHandling);
  app.listen(port, () => console.log(` app listening on port ${port}! 🚀`));
}
export default bootstrap;
