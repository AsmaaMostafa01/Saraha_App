import { Router } from "express";
import { login, signup, signupWithGmail } from "./auth.service.js";
import {
  BadRequestException,
  successResponse,
} from "../../common/utils/index.js";
import * as validators from "./auth.validation.js";
import { validation } from "../../middleware/validation.middleware.js";
const router = Router();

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

router.post("/login", validation(validators.login), async (req, res, next) => {
  const credentials = await login(req.body, `${req.protocol}://${req.host}`);
  return successResponse({
    res,
    message: "user logged in successfully",
    data: { credentials },
  });
});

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
