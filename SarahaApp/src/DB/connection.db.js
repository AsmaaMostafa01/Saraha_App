import mongoose from "mongoose";
import { DB_URI } from "../../config/config.service.js";
import { UserModel } from "./models/index.js";

export const connectDB = async () => {
  try {
    const result = await mongoose.connect(DB_URI, {
      serverSelectionTimeoutMS: 30000,
    });
    await UserModel.syncIndexes();
    console.log("connected to database successfully👌");
  } catch (error) {
    console.log("failed connection to DB❌");
    console.log(error);
  }
};
