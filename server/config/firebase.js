import {
    initializeApp,
    cert,
    getApps
} from "firebase-admin/app";

import { getFirestore } from "firebase-admin/firestore";

const credentials = JSON.parse(
    process.env.FIREBASE_SERVICE_ACCOUNT
);

const app = getApps().length
    ? getApps()[0]
    : initializeApp({
        credential: cert(credentials)
    });

export const db = getFirestore(app);