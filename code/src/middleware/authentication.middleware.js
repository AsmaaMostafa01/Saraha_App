import res from "express/lib/response.js";
import { TokenTypeEnum } from "../common/enums/security.enum.js";
import {
  BadRequestException,
  decodeToken,
  ForbiddenException,
  UnauthorizedException,
} from "../common/utils/index.js";
import { login } from "../modules/auth/auth.service.js";

export const authentication = (tokenType = TokenTypeEnum.Access) => {
  return async (req, res, next) => {
    const [schema, credentials] = req.headers.authorization?.split(" ") || [];
    console.log({ schema, credentials });
    if (!schema || !credentials) {
      throw UnauthorizedException({
        message: "missing authentication key or invalid approach",
      });
    }
    switch (schema) {
      case "Basic":
        const [email, password] =
          Buffer.from(credentials, "base64")?.toString()?.split(":") || [];
        console.log({ email, password });
        await login({ email, password }, `${req.protocol}://${req.host}`);
        break;
      // case "Bearer":
      //   req.user = await decodeToken({
      //     token: credentials,
      //     tokenType,
      //   });
      //   next();
      //   break;
      default:
        const { user, decoded } = await decodeToken({
          token: credentials,
          tokenType,
        });
        ((req.user = user), (req.decoded = decoded));

        break;
    }
    next();
  };
};

export const authorization = (accessRoles = []) => {
  return async (req, res, next) => {
    if (!accessRoles.includes(req.user.role)) {
      throw ForbiddenException({ message: "Not authorized account" });
    }
    next();
  };
};
