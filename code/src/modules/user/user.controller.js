import { Router } from "express";
import {
  profile,
  rotateToken,
  shareProfile,
  profileImage,
  profileCoverImage,
  logout,
  updatePassword,
} from "./user.service.js";
import { successResponse } from "../../common/utils/response/success.response.js";
import {
  authentication,
  authorization,
} from "../../middleware/authentication.middleware.js";
import { TokenTypeEnum } from "../../common/enums/security.enum.js";
import { RoleEnum } from "../../common/enums/user.enum.js";
import { endpoint } from "./user.authorization.js";
import { validation } from "../../middleware/validation.middleware.js";
import * as validators from "./user.validation.js";

import {
  fileFieldValidation,
  localFileUpload,
} from "../../common/utils/index.js";
import { messageRouter } from "../message/index.js";
const router = Router();

router.use("/:receiverId/message", messageRouter);

router.post("/logout", authentication(), async (req, res, next) => {
  const status = await logout(req.body, req.user, req.decoded);
  return successResponse({ res, status });
});

router.patch(
  "/update-password",
  authentication(),

  validation(validators.updatePassword),
  async (req, res, next) => {
    const credentials = await updatePassword(
      req.body,
      req.user,
      `${req.protocol}://${req.host}`,
    );

    return successResponse({ res, data: { ...credentials } });
  },
);

router.patch(
  "/profile-image",
  authentication(),
  localFileUpload({
    customPath: "users/profile",
    vaildation: fileFieldValidation.image,
  }).single("attachment"),
  validation(validators.profileImage),
  async (req, res, next) => {
    const account = await profileImage(req.file, req.user);

    return successResponse({ res, data: { account } });
  },
);

router.patch(
  "/profile-cover-image",
  authentication(),
  localFileUpload({
    customPath: "users//cover",
    vaildation: fileFieldValidation.image,
    maxSize: 8,
  }).array("attachments", 5),
  validation(validators.profileCoverImage),
  async (req, res, next) => {
    const account = await profileCoverImage(req.files, req.user);

    return successResponse({ res, data: { account } });
  },
);
router.get(
  "/",
  authentication(),
  authorization(endpoint.profile),
  async (req, res, next) => {
    const account = await profile(req.user);
    // console.log(req.headers);
    return successResponse({ res, data: { account } });
  },
);

router.get(
  "/:userId/share-profile",
  validation(validators.shareProfile),
  async (req, res, next) => {
    const account = await shareProfile(req.params.userId);

    return successResponse({ res, data: { account } });
  },
);

router.post(
  "/rotate-token",
  authentication(TokenTypeEnum.Refresh),
  async (req, res, next) => {
    const credentials = await rotateToken(
      req.user,
      req.decoded,
      `${req.protocol}://${req.host}`,
    );

    return successResponse({ res, data: { ...credentials }, status: 201 });
  },
);
export default router;
