import { ORIGINS, port } from "../config/config.service.js";
import { globalErrorHandling, sendEmail } from "./common/utils/index.js";
import { connectDB, connectRedis } from "./DB/index.js";
import { authRouter, messageRouter, userRouter } from "./modules/index.js";
import express from "express";
import cors from "cors";
import path, { resolve } from "node:path";
import { get, set, update } from "./common/services/index.js";
import helmet from "helmet";
import { ipKeyGenerator, rateLimit } from "express-rate-limit";
import axios from "axios";
import geoip from "geoip-lite";

async function bootstrap() {
  const app = express();
  //convert buffer data
  const fromWhere = async (ip) => {
    try {
      const response = await axios.get(`https://ipapi.co/${ip}/json`);
      console.log(response.data);
      return response.data;
    } catch (error) {
      console.error(error);
    }
  };
  var corsOptions = {
    origin: function (origin, callback) {
      if (!ORIGINS.includes(origin)) {
        callback(
          new Error(
            "Not authorized origin",
            { cause: { status: 403 } }.ORIGINS,
          ),
        );
      } else {
        callback(null, ORIGINS);
      }
    },
  };
  const limiter = rateLimit({
    windowMs: 2 * 60 * 1000,
    limit: async function (req) {
      // const { country_code } = (await fromWhere(req.ip)) || {};
      console.log(geoip.lookup(req.ip));
      const { country } = geoip.lookup(req.ip);
      return country == "EG" ? 5 : 0;
    },
    statusCode: 500,
    message: "too many trial",
    handler: (req, res, next) => {
      res.status(429).json({ message: "Too many requests" });
    },
    legacyHeaders: true,
    standardHeaders: "draft-8",
    // skipFailedRequests:true,
    // skipSuccessfulRequests:true,
    requestPropertyName: "ratelimit",
    keyGenerator: (req, res, next) => {
      const ip = ipKeyGenerator(req.ip, 56);
      console.log(`${ip}-${req.path}`);
      return `${ip}-${req.path}`;
    },
    store: {
      async incr(key, cb) {
        // get called by keyGenerator
        try {
          const count = await redisClient.incr(key);
          if (count === 1) await redisClient.expire(key, 120); // 2 min TTL
          cb(null, count);
        } catch (err) {
          cb(err);
        }
      },

      async decrement(key) {
        // called by kipFailedRequests:true ,  skipSuccessfulRequests:true,
        await redisClient.decr(key);
      },
    },
  });

  app.set("trust proxy", true);
  app.use(cors(), helmet(), express.json());
  app.use("/uploads", express.static(resolve("../uploads")));

  //DB connection
  await connectDB();
  await connectRedis();

  // await set({ key: "name", value: { userName: "Asmaa" }, ttl: 50 });
  // await set({ key: "gender", value: "female" });
  // await update({ key: "gender", value: "male" });
  // console.log(await get("name"));

  //application routing
  app.get("/", (req, res) => res.send("Hello World!"));
  app.use("/auth", authRouter);
  app.use("/user", userRouter);
  app.use("/message", messageRouter);

  //invalid routing
  app.use("{/*dummy}", (req, res) => {
    return res.status(404).json({ message: "Invalid application routing" });
  });
  //error handling
  app.use(globalErrorHandling);
  app.listen(port, () => console.log(` app listening on port ${port}! 🚀`));
}
export default bootstrap;
