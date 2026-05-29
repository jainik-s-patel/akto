import request from "@/util/request";
import func from "@/util/func";

function normalizeDeviceRows(deviceFlatData = []) {
    return deviceFlatData.map((row) => {
        const next = { ...row };
        if (typeof next.lastTraffic === "number" && next.lastTraffic > 0) {
            next.lastTraffic = func.prettifyEpoch(next.lastTraffic);
        }
        return next;
    });
}

function normalizeAssetRows(rows = []) {
    return rows.map((row) => {
        const next = { ...row };
        if (typeof next.lastSeen === "number" && next.lastSeen > 0) {
            next.lastSeen = func.prettifyEpoch(next.lastSeen);
        }
        return next;
    });
}

function normalizeAssetDevices(assetDevices = {}) {
    const out = {};
    Object.entries(assetDevices).forEach(([key, devices]) => {
        out[key] = (devices || []).map((d) => ({
            ...d,
            lastSeen: typeof d.lastSeen === "number" && d.lastSeen > 0
                ? func.prettifyEpoch(d.lastSeen)
                : d.lastSeen,
        }));
    });
    return out;
}

function normalizeViolationRows(violations = []) {
    return violations.map((row) => ({
        ...row,
        time: typeof row.time === "number" && row.time > 0 ? func.prettifyEpoch(row.time) : row.time,
    }));
}

export function buildAgenticObserveChatMetadata(scope, data = {}) {
    return {
        type: "agentic_observe",
        data: {
            scope,
            ...data,
        },
    };
}

const agenticObserveApi = {
    async fetchAgenticEndpointsData(startTimestamp, endTimestamp) {
        const resp = await request({
            url: "/api/fetchAgenticEndpointsData",
            method: "post",
            data: { startTimestamp, endTimestamp },
        });
        const data = resp || {};
        return {
            deviceFlatData: normalizeDeviceRows(data.deviceFlatData || []),
            devicesByUsername: data.devicesByUsername || {},
            agentRiskData: data.agentRiskData || {},
            summary: data.summary || {},
        };
    },

    async fetchAgenticAssetsData(startTimestamp, endTimestamp) {
        const resp = await request({
            url: "/api/fetchAgenticAssetsData",
            method: "post",
            data: { startTimestamp, endTimestamp },
        });
        const data = resp || {};
        return {
            agenticTreeData: normalizeAssetRows(data.agenticTreeData || []),
            agenticFlatData: normalizeAssetRows(data.agenticFlatData || []),
            assetDevices: normalizeAssetDevices(data.assetDevices || {}),
        };
    },

    async fetchAgenticMcpFlyoutData(apiCollectionId) {
        const id = typeof apiCollectionId === "string" ? parseInt(apiCollectionId, 10) : apiCollectionId;
        const resp = await request({
            url: "/api/fetchAgenticMcpFlyoutData",
            method: "post",
            data: { apiCollectionId: id },
        });
        return resp || { tools: [], resources: [], prompts: [], toolViolations: {} };
    },

    async fetchAgenticSkillsFlyoutData(apiCollectionId) {
        const id = typeof apiCollectionId === "string" ? parseInt(apiCollectionId, 10) : apiCollectionId;
        const resp = await request({
            url: "/api/fetchAgenticSkillsFlyoutData",
            method: "post",
            data: { apiCollectionId: id },
        });
        return resp || { skills: [] };
    },

    async fetchAgenticViolations({ deviceId, assetId, startTimestamp = 0, endTimestamp = 0 } = {}) {
        const resp = await request({
            url: "/api/fetchAgenticViolations",
            method: "post",
            data: { deviceId, assetId, startTimestamp, endTimestamp },
        });
        return normalizeViolationRows(resp?.violations || []);
    },
};

export default agenticObserveApi;
