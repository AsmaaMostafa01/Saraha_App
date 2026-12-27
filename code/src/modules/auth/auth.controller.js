import { Router } from "express";
import {
  confirmEmail,
  login,
  requestForgotPasswordOtp,
  resendConfirmEmail,
  resetForgotPasswordOtp,
  signup,
  signupWithGmail,
  verifyForgotPasswordOtp,
} from "./auth.service.js";
import {
  BadRequestException,
  successResponse,
} from "../../common/utils/index.js";
import * as validators from "./auth.validation.js";
import { validation } from "../../middleware/validation.middleware.js";
import { ipKeyGenerator, rateLimit } from "express-rate-limit";
import geoip from "geoip-lite";
import { redisClient } from "../../DB/redis.connection.js";
import { deleteKey } from "../../common/services/redis.service.js";
const router = Router();

const loginLimiter = rateLimit({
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
  skipSuccessfulRequests: true,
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
        if (count === 1) await redisClient.expire(key, 60); // 2 min TTL
        cb(null, count);
      } catch (err) {
        cb(err);
      }
    },

    async decrement(key) {
      // called by kipFailedRequests:true ,  skipSuccessfulRequests:true,
      if (await redisClient.exists(key)) {
        await redisClient.decr(key);
      }
    },
  },
});

router.post(
  "/signup",
  validation(validators.signup),
  async (req, res, next) => {
    const account = await signup(req.body);
    return successResponse({
      res,
      message: "user signup successfully",
      status: 201,
      data: { account },
    });
  },
);

router.post(
  "/login",
  loginLimiter,
  validation(validators.login),
  async (req, res, next) => {
    const credentials = await login(req.body, `${req.protocol}://${req.host}`);
    await deleteKey(`${req.ip}-${req.path}`);
    return successResponse({
      res,
      message: "user logged in successfully",
      data: { ...credentials },
    });
  },
);

router.patch(
  "/confirm-email",
  validation(validators.confirmEmail),
  async (req, res, next) => {
    await confirmEmail(req.body);
    return successResponse({
      res,
    });
  },
);

router.patch(
  "/resend-confirm-email",
  validation(validators.resendConfirmEmail),
  async (req, res, next) => {
    await resendConfirmEmail(req.body);
    return successResponse({
      res,
    });
  },
);

router.post(
  "/request-forgot-password-code",
  validation(validators.resendConfirmEmail),
  async (req, res, next) => {
    await requestForgotPasswordOtp(req.body);
    return successResponse({
      res,
    });
  },
);

router.patch(
  "/verify-forgot-password-code",
  validation(validators.confirmEmail),
  async (req, res, next) => {
    await verifyForgotPasswordOtp(req.body);
    return successResponse({
      res,
    });
  },
);

router.patch(
  "/reset-forgot-password-code",
  validation(validators.resetForgotPasswordCode),
  async (req, res, next) => {
    await resetForgotPasswordOtp(req.body);
    return successResponse({
      res,
    });
  },
);

router.post("/signup/gmail", async (req, res, next) => {
  const { status, credentials } = await signupWithGmail(
    req.body.idToken,
    `${req.protocol}://${req.host}`, //issuer who genertate token ,
  );
  // console.log(req.body);
  return successResponse({
    res,
    message: "DONE",
    status: status,
    data: { ...credentials },
  });
});

export default router;
