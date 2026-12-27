import mongoose from "mongoose";
import {
  GenderEnum,
  ProviderEnum,
  RoleEnum,
} from "../../common/enums/index.js";

const userSchema = new mongoose.Schema(
  {
    firstName: {
      type: String,
      required: true,
      minLength: [
        2,
        "firstName cannot be less than 2 char but you entered {VALUE}",
      ],
      trim: true,
      maxLength: 30,
    },
    lastName: {
      type: String,
      required: true,
      minLength: [
        2,
        "lastName cannot be less than 2 char but you entered {VALUE}",
      ],
      trim: true,
      maxLength: 30,
    },

    email: { type: String, required: true, unique: true },
    password: {
      type: String,
      required: function () {
        return this.provider == ProviderEnum.System;
        //password required if we sign wiz system only we need to store it in DB
      },
    },
    oldPassword: [String],
    phone: String, //shorthand
    confirmEmail: Date,
    gender: {
      type: Number,
      enum: Object.values(GenderEnum),
      default: GenderEnum.Male,
    },
    provider: {
      type: Number,
      enum: Object.values(ProviderEnum),
      default: ProviderEnum.System,
    },

    role: {
      type: Number,
      enum: Object.values(RoleEnum),
      default: RoleEnum.User,
    },

    changeCredentialTime: Date,
    profilePicture: String,
    coverProfilePicture: [String],
  },
  {
    collection: "users",
    timestamps: true,
    strict: true,
    strictQuery: true,
    autoIndex: true,
    optimisticConcurrency: true,
    toJSON: { virtuals: true },
    toObject: { virtuals: true },
  },
);

userSchema
  .virtual("fullName")
  .set(function (value) {
    const [firstName, lastName] = value?.split(" ") || [];
    this.set({ firstName, lastName });
  })
  .get(function () {
    return this.firstName + " " + this.lastName;
  });

export const UserModel =
  mongoose.models.User || mongoose.model("User", userSchema);
