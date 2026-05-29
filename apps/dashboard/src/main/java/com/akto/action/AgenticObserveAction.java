package com.akto.action;

import com.akto.action.threat_detection.AbstractThreatDetectionAction;
import com.akto.action.threat_detection.DashboardMaliciousEvent;
import com.akto.dao.ApiCollectionsDao;
import com.akto.dao.ApiInfoDao;
import com.akto.dao.McpAuditInfoDao;
import com.akto.dao.context.Context;
import com.akto.dao.monitoring.ModuleInfoDao;
import com.akto.dao.test_editor.YamlTemplateDao;
import com.akto.dao.testing_run_findings.TestingRunIssuesDao;
import com.akto.dto.ApiCollection;
import com.akto.dto.ApiInfo;
import com.akto.dto.traffic.CollectionTags;
import com.akto.dto.type.SingleTypeInfo;
import com.akto.dto.McpAuditInfo;
import com.akto.dto.ComponentRiskAnalysis;
import com.akto.dto.monitoring.ModuleInfo;
import com.akto.dto.test_editor.Info;
import com.akto.dto.test_editor.YamlTemplate;
import com.akto.dto.test_run_findings.TestingRunIssues;
import com.akto.dto.rbac.UsersCollectionsList;
import com.akto.log.LoggerMaker;
import com.akto.log.LoggerMaker.LogDb;
import com.akto.mcp.McpRequestResponseUtils;
import com.akto.usage.UsageMetricCalculator;
import com.akto.util.AgenticObserveUtil;
import com.akto.util.Constants;
import com.akto.util.enums.GlobalEnums;
import com.mongodb.BasicDBObject;
import com.mongodb.client.MongoCursor;
import com.mongodb.client.model.Accumulators;
import com.mongodb.client.model.Aggregates;
import com.mongodb.client.model.Filters;
import com.mongodb.client.model.Projections;
import com.mongodb.client.model.Sorts;
import com.mongodb.client.model.UnwindOptions;
import lombok.Getter;
import lombok.Setter;
import org.apache.commons.lang3.StringUtils;
import org.bson.conversions.Bson;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

public class AgenticObserveAction extends AbstractThreatDetectionAction {

    private static final LoggerMaker loggerMaker = new LoggerMaker(AgenticObserveAction.class, LogDb.DASHBOARD);
    private static final int MAX_THREAT_FETCH_LIMIT = 100_000;

    @Getter
    private BasicDBObject response = new BasicDBObject();

    @Setter
    private int apiCollectionId;

    @Setter
    private String deviceId;

    @Setter
    private String agentPathKey;

    @Setter
    private String url;

    @Setter
    private String method;

    @Setter
    private int startTimestamp;

    @Setter
    private int endTimestamp;

    @Setter
    private String assetId;

    /** Populated by {@link #fetchAgenticAssetsData} for {@link #fetchAgenticViolations} asset filter. */
    private Map<String, Set<Integer>> assetCollectionIdsByAsset = new HashMap<>();

    /**
     * Consolidated tree + summary for DeviceEndpoints page.
     */
    public String fetchAgenticEndpointsData() {
        try {
            if (endTimestamp == 0) {
                endTimestamp = Context.now();
            }
            if (startTimestamp <= 0) {
                startTimestamp = endTimestamp - 365 * Constants.ONE_DAY_TIMESTAMP;
            }

            Set<Integer> demoCollections = getDemoCollections();
            List<ApiCollection> collections = ApiCollectionsDao.instance.findAll(
                    Filters.empty(),
                    Projections.exclude(ApiCollection._URLS)
            );
            collections = collections.stream()
                    .filter(c -> !demoCollections.contains(c.getId()))
                    .filter(AgenticObserveUtil::isAgenticCollection)
                    .collect(Collectors.toList());

            Map<Integer, Integer> trafficMap = ApiInfoDao.instance.getLastTrafficSeen();
            Map<Integer, Double> riskScoreMap = fetchCollectionRiskScores();
            Map<String, ModuleInfo> deviceModules = fetchDeviceModules();

            Map<String, DeviceAggregate> deviceMap = new LinkedHashMap<>();
            Map<String, String> collectionIdToDevice = new HashMap<>();
            Map<Integer, List<ApiInfo>> apiInfosByCollection = fetchApiInfosGroupedByCollection(
                    collections.stream().map(ApiCollection::getId).collect(Collectors.toList())
            );

            for (ApiCollection collection : collections) {
                String hostName = collection.getHostName();
                if (StringUtils.isBlank(hostName)) {
                    continue;
                }
                String devId = AgenticObserveUtil.extractEndpointId(hostName);
                if (StringUtils.isBlank(devId)) {
                    continue;
                }
                collectionIdToDevice.put(String.valueOf(collection.getId()), devId);
                DeviceAggregate device = deviceMap.computeIfAbsent(devId, id -> {
                    DeviceAggregate d = new DeviceAggregate(id);
                    ModuleInfo module = deviceModules.get(id);
                    if (module != null && module.getAdditionalData() != null) {
                        Map<String, Object> ad = module.getAdditionalData();
                        d.username = firstNonBlank(
                                stringVal(ad.get("username")),
                                stringVal(ad.get("userName")),
                                stringVal(ad.get("user")),
                                stringVal(ad.get("email"))
                        );
                        d.team = stringVal(ad.get("team"));
                        d.role = stringVal(ad.get("userRole"));
                    }
                    d.os = AgenticObserveUtil.inferOsFromDeviceId(id);
                    return d;
                });

                String serviceName = AgenticObserveUtil.extractServiceName(hostName);
                String childKey = AgenticObserveUtil.toChildPathKey(serviceName);
                String clientType = AgenticObserveUtil.getClientTypeFromCollection(collection);
                int skillCount = AgenticObserveUtil.skillCount(collection);
                double collRisk = riskScoreMap.getOrDefault(collection.getId(), 0.0);
                int traffic = trafficMap.getOrDefault(collection.getId(), 0);

                ChildAggregate child = device.children.computeIfAbsent(childKey, k -> new ChildAggregate());
                child.pathKey = childKey;
                child.endpoint = AgenticObserveUtil.formatDisplayName(serviceName != null ? serviceName : hostName);
                child.type = clientType;
                child.collectionIds.add(collection.getId());
                child.skillCount = Math.max(child.skillCount, skillCount);
                if (collRisk > child.riskScore) {
                    child.riskScore = collRisk;
                }
                if (traffic > child.lastTraffic) {
                    child.lastTraffic = traffic;
                }

                List<ApiInfo> infos = apiInfosByCollection.getOrDefault(collection.getId(), Collections.emptyList());
                for (ApiInfo info : infos) {
                    AgenticObserveUtil.mergeViolations(child.violations, info.getViolations());
                    if (info.getRiskScore() > child.riskScore) {
                        child.riskScore = info.getRiskScore();
                    }
                }

                if (collRisk > device.maxRisk) {
                    device.maxRisk = collRisk;
                }
                if (traffic > device.maxTraffic) {
                    device.maxTraffic = traffic;
                }
                if (AgenticObserveUtil.hasPersonalAccountTag(collection)) {
                    device.hasPersonalAccount = true;
                }
                AgenticObserveUtil.mergeViolations(device.violations, aggregateViolationsFromApiInfos(infos));
            }

            // Devices from modules without collections yet
            for (Map.Entry<String, ModuleInfo> entry : deviceModules.entrySet()) {
                deviceMap.computeIfAbsent(entry.getKey(), id -> {
                    DeviceAggregate d = new DeviceAggregate(id);
                    Map<String, Object> ad = entry.getValue().getAdditionalData();
                    if (ad != null) {
                        d.username = firstNonBlank(
                                stringVal(ad.get("username")),
                                stringVal(ad.get("userName")),
                                stringVal(ad.get("user")),
                                stringVal(ad.get("email"))
                        );
                        d.team = stringVal(ad.get("team"));
                        d.role = stringVal(ad.get("userRole"));
                    }
                    d.os = AgenticObserveUtil.inferOsFromDeviceId(id);
                    return d;
                });
            }

            enrichViolationsFromThreats(deviceMap, collectionIdToDevice, demoCollections);
            enrichViolationsFromIssues(deviceMap, collectionIdToDevice, demoCollections);

            List<BasicDBObject> deviceFlatData = new ArrayList<>();
            Map<String, BasicDBObject> agentRiskData = new HashMap<>();
            Map<String, List<BasicDBObject>> devicesByUsername = new HashMap<>();

            for (DeviceAggregate device : deviceMap.values()) {
                BasicDBObject deviceRow = new BasicDBObject();
                deviceRow.put("path", Collections.singletonList(device.deviceId));
                deviceRow.put("endpoint", device.deviceId);
                deviceRow.put("os", device.os);
                deviceRow.put("userCount", 1);
                deviceRow.put("riskScore", AgenticObserveUtil.roundRiskScore(device.maxRisk));
                deviceRow.put("username", StringUtils.defaultIfBlank(device.username, "-"));
                deviceRow.put("group", StringUtils.defaultIfBlank(device.team, ""));
                deviceRow.put("role", StringUtils.defaultIfBlank(device.role, ""));
                deviceRow.put("violations", toViolationsObject(device.violations));
                deviceRow.put("lastTraffic", device.maxTraffic);
                if (device.hasPersonalAccount) {
                    deviceRow.put("hasPersonalAccount", true);
                }
                deviceFlatData.add(deviceRow);

                if (StringUtils.isNotBlank(device.username) && !"-".equals(device.username)) {
                    BasicDBObject devSummary = new BasicDBObject();
                    devSummary.put("endpoint", device.deviceId);
                    devSummary.put("os", device.os);
                    devicesByUsername.computeIfAbsent(device.username, k -> new ArrayList<>()).add(devSummary);
                }

                for (ChildAggregate child : device.children.values()) {
                    List<String> path = new ArrayList<>();
                    path.add(device.deviceId);
                    path.add(child.pathKey);
                    BasicDBObject childRow = new BasicDBObject();
                    childRow.put("path", path);
                    childRow.put("endpoint", child.endpoint);
                    childRow.put("type", child.type);
                    childRow.put("collectionIds", new ArrayList<>(child.collectionIds));
                    if (child.skillCount > 0) {
                        childRow.put("skillCount", child.skillCount);
                    }
                    childRow.put("lastTraffic", child.lastTraffic);
                    deviceFlatData.add(childRow);

                    String riskKey = String.join("/", path);
                    BasicDBObject riskEntry = new BasicDBObject();
                    riskEntry.put("riskScore", AgenticObserveUtil.roundRiskScore(child.riskScore));
                    Map<String, Integer> v = child.violations;
                    if (v.values().stream().anyMatch(c -> c > 0)) {
                        riskEntry.put("violations", toViolationsObject(v));
                    }
                    agentRiskData.put(riskKey, riskEntry);
                }
            }

            BasicDBObject summary = buildSummary(deviceMap, deviceFlatData);

            response.put("deviceFlatData", deviceFlatData);
            response.put("devicesByUsername", devicesByUsername);
            response.put("agentRiskData", agentRiskData);
            response.put("summary", summary);
            return SUCCESS.toUpperCase();
        } catch (Exception e) {
            loggerMaker.errorAndAddToDb("Error fetching agentic endpoints data: " + e.getMessage());
            addActionError("Error fetching agentic endpoints data: " + e.getMessage());
            return ERROR.toUpperCase();
        }
    }

    /**
     * MCP tools / resources / prompts for McpFlyout.
     */
    public String fetchAgenticMcpFlyoutData() {
        response = new BasicDBObject();
        if (apiCollectionId <= 0) {
            addActionError("apiCollectionId is required");
            return ERROR.toUpperCase();
        }
        try {
            ApiCollection collection = ApiCollectionsDao.instance.findOne(
                    Filters.eq(Constants.ID, apiCollectionId),
                    Projections.include(ApiCollection.HOST_NAME)
            );
            if (collection == null) {
                addActionError("Collection not found");
                return ERROR.toUpperCase();
            }
            String mcpName = McpRequestResponseUtils.extractServiceNameFromHost(collection.getHostName());
            if (StringUtils.isBlank(mcpName)) {
                response.put("tools", new ArrayList<>());
                response.put("resources", new ArrayList<>());
                response.put("prompts", new ArrayList<>());
                response.put("toolViolations", new BasicDBObject());
                return SUCCESS.toUpperCase();
            }

            Bson filter = Filters.and(
                    Filters.eq(McpAuditInfo.MCP_HOST, mcpName),
                    Filters.ne(McpAuditInfo.TYPE, McpAuditInfo.TYPE_AGENT_SKILL)
            );
            List<McpAuditInfo> auditRows = McpAuditInfoDao.instance.findAll(filter, 0, 2_000, null);

            List<BasicDBObject> tools = new ArrayList<>();
            List<BasicDBObject> resources = new ArrayList<>();
            List<BasicDBObject> prompts = new ArrayList<>();
            BasicDBObject toolViolations = new BasicDBObject();
            int id = 0;

            for (McpAuditInfo row : auditRows) {
                if (row == null || StringUtils.isBlank(row.getType())) {
                    continue;
                }
                String type = row.getType().toLowerCase(Locale.ROOT);
                String name = row.getResourceName();
                if (StringUtils.isBlank(name)) {
                    continue;
                }
                BasicDBObject item = new BasicDBObject();
                item.put("id", id++);
                item.put("name", name);
                item.put("description", StringUtils.defaultString(row.getRemarks(), ""));
                item.put("riskLevel", mapRiskLevel(row));
                item.put("params", new ArrayList<>());

                if (type.contains("tool")) {
                    tools.add(item);
                    int violCount = countViolationsForResource(apiCollectionId, name);
                    if (violCount > 0) {
                        toolViolations.put(name, violCount);
                    }
                } else if (type.contains("resource")) {
                    item.put("uri", name);
                    resources.add(item);
                } else if (type.contains("prompt")) {
                    item.put("args", new ArrayList<>());
                    prompts.add(item);
                }
            }

            response.put("tools", tools);
            response.put("resources", resources);
            response.put("prompts", prompts);
            response.put("toolViolations", toolViolations);
            return SUCCESS.toUpperCase();
        } catch (Exception e) {
            loggerMaker.errorAndAddToDb("Error fetching MCP flyout data: " + e.getMessage());
            addActionError("Error fetching MCP flyout data: " + e.getMessage());
            return ERROR.toUpperCase();
        }
    }

    /**
     * Skills list for SkillsFlyout (AI agent collections).
     */
    public String fetchAgenticSkillsFlyoutData() {
        response = new BasicDBObject();
        if (apiCollectionId <= 0) {
            addActionError("apiCollectionId is required");
            return ERROR.toUpperCase();
        }
        try {
            ApiCollection collection = ApiCollectionsDao.instance.findOne(Filters.eq(Constants.ID, apiCollectionId));
            Set<String> skillNames = AgenticObserveUtil.getSkillNames(collection);

            List<ApiInfo> apiInfos = ApiInfoDao.instance.findAll(
                    Filters.eq(ApiInfo.ID_API_COLLECTION_ID, apiCollectionId)
            );

            Map<String, Double> riskBySkill = new HashMap<>();
            Map<String, Integer> violationsBySkill = new HashMap<>();
            for (ApiInfo info : apiInfos) {
                if (info.getId() == null || info.getId().getUrl() == null) {
                    continue;
                }
                String url = info.getId().getUrl();
                int idx = url.indexOf("skills/");
                if (idx < 0) {
                    continue;
                }
                String skillName = url.substring(idx + "skills/".length());
                if (StringUtils.isBlank(skillName)) {
                    continue;
                }
                skillNames.add(skillName);
                riskBySkill.merge(skillName, (double) info.getRiskScore(), Math::max);
                int vCount = sumViolations(info.getViolations());
                if (vCount > 0) {
                    violationsBySkill.put(skillName, vCount);
                }
            }

            List<BasicDBObject> skills = new ArrayList<>();
            int i = 0;
            for (String name : skillNames) {
                BasicDBObject skill = new BasicDBObject();
                skill.put("id", i++);
                skill.put("name", AgenticObserveUtil.formatDisplayName(name));
                skill.put("rawName", name);
                skill.put("isNew", false);
                skill.put("violations", violationsBySkill.getOrDefault(name, 0));
                skill.put("blocked", false);
                skill.put("riskScore", riskBySkill.getOrDefault(name, 0.0));
                skills.add(skill);
            }

            response.put("skills", skills);
            return SUCCESS.toUpperCase();
        } catch (Exception e) {
            loggerMaker.errorAndAddToDb("Error fetching skills flyout data: " + e.getMessage());
            addActionError("Error fetching skills flyout data: " + e.getMessage());
            return ERROR.toUpperCase();
        }
    }

    /**
     * Agentic assets tree + flat lookup + devices per asset (AgenticAssetsPage / AgenticAssetFlyout).
     */
    public String fetchAgenticAssetsData() {
        try {
            if (endTimestamp == 0) {
                endTimestamp = Context.now();
            }
            if (startTimestamp <= 0) {
                startTimestamp = endTimestamp - 365 * Constants.ONE_DAY_TIMESTAMP;
            }

            Set<Integer> demoCollections = getDemoCollections();
            List<ApiCollection> collections = ApiCollectionsDao.instance.findAll(
                    Filters.empty(),
                    Projections.exclude(ApiCollection._URLS)
            );
            collections = collections.stream()
                    .filter(AgenticObserveUtil::isInventoryCollection)
                    .filter(c -> !demoCollections.contains(c.getId()))
                    .collect(Collectors.toList());

            Map<Integer, Integer> trafficMap = ApiInfoDao.instance.getLastTrafficSeen();
            Map<Integer, Double> riskScoreMap = fetchCollectionRiskScores();
            Map<String, ModuleInfo> deviceModules = fetchDeviceModules();
            Map<Integer, List<ApiInfo>> apiInfosByCollection = fetchApiInfosGroupedByCollection(
                    collections.stream().map(ApiCollection::getId).collect(Collectors.toList())
            );

            Map<String, AssetAggregate> assets = new LinkedHashMap<>();
            Set<String> agentGroupKeys = new HashSet<>();
            assetCollectionIdsByAsset = new HashMap<>();

            for (ApiCollection collection : collections) {
                CollectionTags assetTag = AgenticObserveUtil.findAssetTag(collection);
                if (assetTag == null || StringUtils.isBlank(assetTag.getValue())) {
                    continue;
                }
                if (AgenticObserveUtil.ASSET_BROWSER_LLM_AGENT.equals(assetTag.getKeyName())) {
                    continue;
                }
                String groupKey = assetTag.getValue();
                agentGroupKeys.add(groupKey);
                String assetId = "agent-" + AgenticObserveUtil.toChildPathKey(groupKey);
                AssetAggregate agg = assets.computeIfAbsent(assetId,
                        k -> new AssetAggregate(assetId, groupKey, AgenticObserveUtil.getAgentTypeFromAssetValue(groupKey)));
                agg.assetTagValue = groupKey;
                accumulateCollectionOnAsset(agg, collection, apiInfosByCollection, trafficMap, riskScoreMap, deviceModules);
            }

            for (ApiCollection collection : collections) {
                CollectionTags typeTag = AgenticObserveUtil.findTypeTag(collection);
                if (typeTag == null) {
                    continue;
                }
                if (AgenticObserveUtil.TYPE_GEN_AI.equals(typeTag.getKeyName())) {
                    continue;
                }
                String hostName = collection.getHostName();
                if (StringUtils.isBlank(hostName)) {
                    continue;
                }
                String serviceName = AgenticObserveUtil.extractServiceName(hostName);
                if (StringUtils.isBlank(serviceName)) {
                    continue;
                }
                if (agentGroupKeys.contains(serviceName)) {
                    continue;
                }
                String assetId = "service-" + AgenticObserveUtil.toChildPathKey(serviceName);
                String clientType = AgenticObserveUtil.getTypeFromCollection(collection);
                AssetAggregate agg = assets.computeIfAbsent(assetId,
                        k -> new AssetAggregate(assetId, serviceName, clientType));
                accumulateCollectionOnAsset(agg, collection, apiInfosByCollection, trafficMap, riskScoreMap, deviceModules);
            }

            for (ApiCollection collection : collections) {
                for (String skillName : AgenticObserveUtil.getSkillNames(collection)) {
                    String assetId = "skill-" + AgenticObserveUtil.toChildPathKey(skillName);
                    AssetAggregate agg = assets.computeIfAbsent(assetId,
                            k -> new AssetAggregate(assetId, skillName, AgenticObserveUtil.CLIENT_TYPE_SKILL));
                    accumulateCollectionOnAsset(agg, collection, apiInfosByCollection, trafficMap, riskScoreMap, deviceModules);
                }
            }

            enrichAssetViolationsFromThreats(assets, demoCollections);
            enrichAssetViolationsFromIssues(assets, demoCollections);

            List<BasicDBObject> agenticTreeData = new ArrayList<>();
            List<BasicDBObject> agenticFlatData = new ArrayList<>();
            BasicDBObject assetDevices = new BasicDBObject();

            for (AssetAggregate agg : assets.values()) {
                assetCollectionIdsByAsset.put(agg.id, new HashSet<>(agg.collectionIds));
                agg.endpointCount = agg.deviceIds.size();
                agenticTreeData.add(toAssetTreeRow(agg, Collections.singletonList(agg.id)));
                agenticFlatData.add(toAssetFlatRow(agg));
                assetDevices.put(agg.id, buildDeviceRows(agg, deviceModules));
            }

            response.put("agenticTreeData", agenticTreeData);
            response.put("agenticFlatData", agenticFlatData);
            response.put("assetDevices", assetDevices);
            return SUCCESS.toUpperCase();
        } catch (Exception e) {
            loggerMaker.errorAndAddToDb("Error fetching agentic assets data: " + e.getMessage());
            addActionError("Error fetching agentic assets data: " + e.getMessage());
            return ERROR.toUpperCase();
        }
    }

    /**
     * Guardrail / threat violation rows for DeviceFlyout.
     */
    public String fetchAgenticViolations() {
        response = new BasicDBObject();
        try {
            if (endTimestamp == 0) {
                endTimestamp = Context.now();
            }
            if (startTimestamp <= 0) {
                startTimestamp = endTimestamp - 90 * Constants.ONE_DAY_TIMESTAMP;
            }
            Set<Integer> demoCollections = getDemoCollections();
            Set<Integer> collectionIds = StringUtils.isNotBlank(assetId)
                    ? resolveCollectionIdsForAsset(assetId)
                    : resolveCollectionIdsForDevice();
            List<BasicDBObject> rows = new ArrayList<>();

            List<DashboardMaliciousEvent> threats = super.fetchAllMaliciousEvents(
                    startTimestamp, endTimestamp, MAX_THREAT_FETCH_LIMIT, null);
            int id = 0;
            for (DashboardMaliciousEvent event : threats) {
                if (demoCollections.contains(event.getApiCollectionId())) {
                    continue;
                }
                if (!collectionIds.isEmpty() && !collectionIds.contains(event.getApiCollectionId())) {
                    continue;
                }
                String sev = AgenticObserveUtil.normalizeSeverityKey(event.getSeverity());
                if (sev == null) {
                    sev = "medium";
                }
                BasicDBObject row = new BasicDBObject();
                row.put("id", id++);
                row.put("severity", sev);
                row.put("title", StringUtils.defaultIfBlank(event.getFilterId(), "Policy violation"));
                row.put("description", StringUtils.defaultIfBlank(event.getUrl(), event.getHost()));
                row.put("agent", StringUtils.defaultIfBlank(event.getHost(), "Unknown"));
                row.put("agentType", AgenticObserveUtil.CLIENT_TYPE_MCP_SERVER);
                row.put("time", event.getTimestamp());
                rows.add(row);
            }

            Bson issuesFilter = Filters.and(
                    Filters.gte(TestingRunIssues.CREATION_TIME, startTimestamp),
                    Filters.lte(TestingRunIssues.CREATION_TIME, endTimestamp),
                    Filters.eq(TestingRunIssues.TEST_RUN_ISSUES_STATUS, GlobalEnums.TestRunIssueStatus.OPEN)
            );
            if (!collectionIds.isEmpty()) {
                issuesFilter = Filters.and(issuesFilter, Filters.in(TestingRunIssues.ID_API_COLLECTION_ID, collectionIds));
            }
            List<TestingRunIssues> issues = TestingRunIssuesDao.instance.findAll(issuesFilter);
            Map<String, String> testNames = fetchTestNames(issues);

            for (TestingRunIssues issue : issues) {
                if (issue.getId() == null) {
                    continue;
                }
                GlobalEnums.Severity severity = issue.getSeverity();
                String sev = severity != null
                        ? AgenticObserveUtil.normalizeSeverityKey(severity.name())
                        : "medium";
                if (sev == null) {
                    sev = "medium";
                }
                String subCategory = issue.getId().getTestSubCategory();
                BasicDBObject row = new BasicDBObject();
                row.put("id", id++);
                row.put("severity", sev);
                row.put("title", testNames.getOrDefault(subCategory, StringUtils.defaultString(subCategory, "Security issue")));
                row.put("description", subCategory);
                row.put("agent", issue.getId().getApiInfoKey() != null ? issue.getId().getApiInfoKey().getUrl() : "Unknown");
                row.put("agentType", AgenticObserveUtil.CLIENT_TYPE_AI_AGENT);
                row.put("time", issue.getCreationTime());
                rows.add(row);
            }

            rows.sort((a, b) -> Integer.compare(b.getInt("time", 0), a.getInt("time", 0)));
            response.put("violations", rows);
            return SUCCESS.toUpperCase();
        } catch (Exception e) {
            loggerMaker.errorAndAddToDb("Error fetching agentic violations: " + e.getMessage());
            addActionError("Error fetching agentic violations: " + e.getMessage());
            return ERROR.toUpperCase();
        }
    }

    // ─── helpers ─────────────────────────────────────────────────────────────

    private static class DeviceAggregate {
        final String deviceId;
        String username;
        String team;
        String role;
        String os = "mac";
        double maxRisk;
        int maxTraffic;
        boolean hasPersonalAccount;
        Map<String, Integer> violations = AgenticObserveUtil.emptyViolations();
        Map<String, ChildAggregate> children = new LinkedHashMap<>();

        DeviceAggregate(String deviceId) {
            this.deviceId = deviceId;
        }
    }

    private static class ChildAggregate {
        String pathKey;
        String endpoint;
        String type;
        Set<Integer> collectionIds = new HashSet<>();
        int skillCount;
        double riskScore;
        int lastTraffic;
        Map<String, Integer> violations = AgenticObserveUtil.emptyViolations();
    }

    private Map<String, ModuleInfo> fetchDeviceModules() {
        List<ModuleInfo> modules = ModuleInfoDao.instance.findAll(
                Filters.eq(ModuleInfo.MODULE_TYPE, ModuleInfo.ModuleType.MCP_ENDPOINT_SHIELD)
        );
        Map<String, ModuleInfo> map = new HashMap<>();
        for (ModuleInfo m : modules) {
            if (m != null && StringUtils.isNotBlank(m.getName())) {
                map.put(m.getName(), m);
            }
        }
        return map;
    }

    private Map<Integer, Double> fetchCollectionRiskScores() {
        Map<Integer, Double> riskScoreMap = new HashMap<>();
        try {
            List<Bson> pipeline = new ArrayList<>();
            try {
                List<Integer> collectionIds = UsersCollectionsList.getCollectionsIdForUser(
                        Context.userId.get(), Context.accountId.get());
                if (collectionIds != null) {
                    pipeline.add(Aggregates.match(Filters.in(SingleTypeInfo._COLLECTION_IDS, collectionIds)));
                }
            } catch (Exception ignored) {
            }
            UnwindOptions unwindOptions = new UnwindOptions();
            unwindOptions.preserveNullAndEmptyArrays(false);
            pipeline.add(Aggregates.unwind("$collectionIds", unwindOptions));
            BasicDBObject groupId = new BasicDBObject("apiCollectionId", "$collectionIds");
            pipeline.add(Aggregates.sort(Sorts.descending(ApiInfo.RISK_SCORE)));
            pipeline.add(Aggregates.group(groupId, Accumulators.max(ApiInfo.RISK_SCORE, "$riskScore")));

            MongoCursor<BasicDBObject> cursor = ApiInfoDao.instance.getMCollection()
                    .aggregate(pipeline, BasicDBObject.class).cursor();
            while (cursor.hasNext()) {
                BasicDBObject doc = cursor.next();
                BasicDBObject id = (BasicDBObject) doc.get("_id");
                if (id != null && doc.get(ApiInfo.RISK_SCORE) != null) {
                    riskScoreMap.put(id.getInt("apiCollectionId"), doc.getDouble(ApiInfo.RISK_SCORE));
                }
            }
        } catch (Exception e) {
            loggerMaker.errorAndAddToDb("Error loading risk scores: " + e.getMessage());
        }
        return riskScoreMap;
    }

    private Map<Integer, List<ApiInfo>> fetchApiInfosGroupedByCollection(List<Integer> collectionIds) {
        Map<Integer, List<ApiInfo>> result = new HashMap<>();
        if (collectionIds == null || collectionIds.isEmpty()) {
            return result;
        }
        Bson filter = Filters.in(ApiInfo.ID_API_COLLECTION_ID, collectionIds);
        List<ApiInfo> all = ApiInfoDao.instance.findAll(
                filter,
                Projections.include(
                        ApiInfo.ID_API_COLLECTION_ID,
                        ApiInfo.ID_URL,
                        ApiInfo.ID_METHOD,
                        ApiInfo.VIOLATIONS,
                        ApiInfo.RISK_SCORE,
                        ApiInfo.LAST_SEEN
                )
        );
        for (ApiInfo info : all) {
            if (info.getId() == null) {
                continue;
            }
            result.computeIfAbsent(info.getId().getApiCollectionId(), k -> new ArrayList<>()).add(info);
        }
        return result;
    }

    private Map<String, Integer> aggregateViolationsFromApiInfos(List<ApiInfo> infos) {
        Map<String, Integer> merged = AgenticObserveUtil.emptyViolations();
        if (infos == null) {
            return merged;
        }
        for (ApiInfo info : infos) {
            AgenticObserveUtil.mergeViolations(merged, info.getViolations());
        }
        return merged;
    }

    private void enrichViolationsFromThreats(
            Map<String, DeviceAggregate> deviceMap,
            Map<String, String> collectionIdToDevice,
            Set<Integer> demoCollections
    ) {
        List<DashboardMaliciousEvent> threats = super.fetchAllMaliciousEvents(
                startTimestamp, endTimestamp, MAX_THREAT_FETCH_LIMIT, null);
        for (DashboardMaliciousEvent event : threats) {
            if (demoCollections.contains(event.getApiCollectionId())) {
                continue;
            }
            String devId = collectionIdToDevice.get(String.valueOf(event.getApiCollectionId()));
            if (devId == null) {
                continue;
            }
            DeviceAggregate device = deviceMap.get(devId);
            if (device == null) {
                continue;
            }
            String sev = AgenticObserveUtil.normalizeSeverityKey(event.getSeverity());
            if (sev != null) {
                device.violations.put(sev, device.violations.getOrDefault(sev, 0) + 1);
            }
        }
    }

    private void accumulateCollectionOnAsset(
            AssetAggregate agg,
            ApiCollection collection,
            Map<Integer, List<ApiInfo>> apiInfosByCollection,
            Map<Integer, Integer> trafficMap,
            Map<Integer, Double> riskScoreMap,
            Map<String, ModuleInfo> deviceModules
    ) {
        String hostName = collection.getHostName();
        if (StringUtils.isNotBlank(hostName)) {
            String devId = AgenticObserveUtil.extractEndpointId(hostName);
            if (StringUtils.isNotBlank(devId)) {
                agg.deviceIds.add(devId);
                ModuleInfo module = deviceModules.get(devId);
                if (module != null && module.getAdditionalData() != null) {
                    String team = stringVal(module.getAdditionalData().get("team"));
                    if (StringUtils.isNotBlank(team)) {
                        agg.teamCounts.put(team, agg.teamCounts.getOrDefault(team, 0) + 1);
                    }
                }
            }
        }
        agg.collectionIds.add(collection.getId());
        List<ApiInfo> infos = apiInfosByCollection.getOrDefault(collection.getId(), Collections.emptyList());
        int traffic = trafficMap.getOrDefault(collection.getId(), 0);
        double collRisk = riskScoreMap.getOrDefault(collection.getId(), 0.0);
        if (collRisk > agg.maxRisk) {
            agg.maxRisk = collRisk;
        }
        if (traffic > agg.maxTraffic) {
            agg.maxTraffic = traffic;
        }
        agg.skillCount = Math.max(agg.skillCount, AgenticObserveUtil.skillCount(collection));
        String tagValue = AgenticObserveUtil.getAssetTagValue(collection);
        if (StringUtils.isNotBlank(tagValue)) {
            agg.assetTagValue = tagValue;
        }
        agg.apiInfoCount += infos.size();
        for (ApiInfo info : infos) {
            AgenticObserveUtil.mergeViolations(agg.violations, info.getViolations());
            if (info.getRiskScore() > agg.maxRisk) {
                agg.maxRisk = info.getRiskScore();
            }
        }
    }

    private Map<Integer, Set<String>> buildCollectionIdToAssetIds(Map<String, AssetAggregate> assets) {
        Map<Integer, Set<String>> map = new HashMap<>();
        for (AssetAggregate agg : assets.values()) {
            for (Integer collectionId : agg.collectionIds) {
                map.computeIfAbsent(collectionId, k -> new HashSet<>()).add(agg.id);
            }
        }
        return map;
    }

    private void enrichAssetViolationsFromThreats(
            Map<String, AssetAggregate> assets,
            Set<Integer> demoCollections
    ) {
        Map<Integer, Set<String>> collectionIdToAssets = buildCollectionIdToAssetIds(assets);
        List<DashboardMaliciousEvent> threats = super.fetchAllMaliciousEvents(
                startTimestamp, endTimestamp, MAX_THREAT_FETCH_LIMIT, null);
        for (DashboardMaliciousEvent event : threats) {
            if (demoCollections.contains(event.getApiCollectionId())) {
                continue;
            }
            Set<String> assetIds = collectionIdToAssets.get(event.getApiCollectionId());
            if (assetIds == null || assetIds.isEmpty()) {
                continue;
            }
            String sev = AgenticObserveUtil.normalizeSeverityKey(event.getSeverity());
            if (sev == null) {
                continue;
            }
            for (String assetId : assetIds) {
                AssetAggregate agg = assets.get(assetId);
                if (agg != null) {
                    agg.violations.put(sev, agg.violations.getOrDefault(sev, 0) + 1);
                }
            }
        }
    }

    private void enrichAssetViolationsFromIssues(
            Map<String, AssetAggregate> assets,
            Set<Integer> demoCollections
    ) {
        Map<Integer, Set<String>> collectionIdToAssets = buildCollectionIdToAssetIds(assets);
        Bson filter = Filters.and(
                Filters.gte(TestingRunIssues.CREATION_TIME, startTimestamp),
                Filters.lte(TestingRunIssues.CREATION_TIME, endTimestamp),
                Filters.eq(TestingRunIssues.TEST_RUN_ISSUES_STATUS, GlobalEnums.TestRunIssueStatus.OPEN),
                Filters.nin(TestingRunIssues.ID_API_COLLECTION_ID, demoCollections)
        );
        List<TestingRunIssues> issues = TestingRunIssuesDao.instance.findAll(filter);
        for (TestingRunIssues issue : issues) {
            if (issue.getId() == null || issue.getId().getApiInfoKey() == null) {
                continue;
            }
            int collectionId = issue.getId().getApiInfoKey().getApiCollectionId();
            Set<String> assetIds = collectionIdToAssets.get(collectionId);
            if (assetIds == null || assetIds.isEmpty()) {
                continue;
            }
            GlobalEnums.Severity severity = issue.getSeverity();
            String sev = severity != null
                    ? AgenticObserveUtil.normalizeSeverityKey(severity.name())
                    : null;
            if (sev == null) {
                continue;
            }
            for (String assetId : assetIds) {
                AssetAggregate agg = assets.get(assetId);
                if (agg != null) {
                    agg.violations.put(sev, agg.violations.getOrDefault(sev, 0) + 1);
                }
            }
        }
    }

    private void enrichViolationsFromIssues(
            Map<String, DeviceAggregate> deviceMap,
            Map<String, String> collectionIdToDevice,
            Set<Integer> demoCollections
    ) {
        Bson filter = Filters.and(
                Filters.gte(TestingRunIssues.CREATION_TIME, startTimestamp),
                Filters.lte(TestingRunIssues.CREATION_TIME, endTimestamp),
                Filters.eq(TestingRunIssues.TEST_RUN_ISSUES_STATUS, GlobalEnums.TestRunIssueStatus.OPEN),
                Filters.nin(TestingRunIssues.ID_API_COLLECTION_ID, demoCollections)
        );
        List<TestingRunIssues> issues = TestingRunIssuesDao.instance.findAll(filter);
        for (TestingRunIssues issue : issues) {
            if (issue.getId() == null || issue.getId().getApiInfoKey() == null) {
                continue;
            }
            String devId = collectionIdToDevice.get(String.valueOf(issue.getId().getApiInfoKey().getApiCollectionId()));
            if (devId == null) {
                continue;
            }
            DeviceAggregate device = deviceMap.get(devId);
            if (device == null) {
                continue;
            }
            GlobalEnums.Severity severity = issue.getSeverity();
            String sev = severity != null ? AgenticObserveUtil.normalizeSeverityKey(severity.name()) : null;
            if (sev != null) {
                device.violations.put(sev, device.violations.getOrDefault(sev, 0) + 1);
            }
        }
    }

    private BasicDBObject buildSummary(Map<String, DeviceAggregate> deviceMap, List<BasicDBObject> deviceFlatData) {
        BasicDBObject summary = new BasicDBObject();
        int deviceCount = deviceMap.size();
        Set<String> users = new HashSet<>();
        int agentChildCount = 0;
        Map<String, Integer> violationsBySeverity = AgenticObserveUtil.emptyViolations();
        Map<String, Integer> osCounts = new LinkedHashMap<>();
        osCounts.put("mac", 0);
        osCounts.put("windows", 0);
        osCounts.put("linux", 0);

        for (DeviceAggregate d : deviceMap.values()) {
            if (StringUtils.isNotBlank(d.username) && !"-".equals(d.username)) {
                users.add(d.username);
            }
            osCounts.put(d.os, osCounts.getOrDefault(d.os, 0) + 1);
            AgenticObserveUtil.mergeViolations(violationsBySeverity, d.violations);
            agentChildCount += d.children.size();
        }

        int totalViolations = violationsBySeverity.values().stream().mapToInt(Integer::intValue).sum();

        summary.put("totalEndpoints", agentChildCount);
        summary.put("totalUsers", users.size());
        summary.put("totalViolations", totalViolations);
        summary.put("deviceCount", deviceCount);

        List<BasicDBObject> severityChart = new ArrayList<>();
        severityChart.add(severitySlice("Critical", violationsBySeverity.get("critical"), "#DC2626"));
        severityChart.add(severitySlice("High", violationsBySeverity.get("high"), "#F97316"));
        severityChart.add(severitySlice("Medium", violationsBySeverity.get("medium"), "#EAB308"));
        severityChart.add(severitySlice("Low", violationsBySeverity.get("low"), "#D1D5DB"));
        summary.put("violationsBySeverity", severityChart);

        BasicDBObject osTrend = new BasicDBObject();
        osTrend.put("mac", Collections.nCopies(12, osCounts.get("mac")));
        osTrend.put("windows", Collections.nCopies(12, osCounts.get("windows")));
        osTrend.put("linux", Collections.nCopies(12, osCounts.get("linux")));
        summary.put("osTrend", osTrend);

        List<Integer> endpointsSpark = sparkline(agentChildCount);
        List<Integer> usersSpark = sparkline(users.size());
        List<Integer> violationsSpark = sparkline(totalViolations);
        BasicDBObject sparklines = new BasicDBObject();
        sparklines.put("endpoints", endpointsSpark);
        sparklines.put("users", usersSpark);
        sparklines.put("violations", violationsSpark);
        summary.put("statSparklines", sparklines);

        return summary;
    }

    private static List<Integer> sparkline(int current) {
        List<Integer> points = new ArrayList<>();
        for (int i = 0; i < 11; i++) {
            points.add(Math.max(0, (int) (current * (0.7 + 0.03 * i))));
        }
        points.add(Math.max(0, current));
        return points;
    }

    private static BasicDBObject severitySlice(String name, int y, String color) {
        BasicDBObject o = new BasicDBObject();
        o.put("name", name);
        o.put("y", y);
        o.put("color", color);
        return o;
    }

    private static BasicDBObject toViolationsObject(Map<String, Integer> v) {
        BasicDBObject o = new BasicDBObject();
        o.put("critical", v.getOrDefault("critical", 0));
        o.put("high", v.getOrDefault("high", 0));
        o.put("medium", v.getOrDefault("medium", 0));
        o.put("low", v.getOrDefault("low", 0));
        return o;
    }

    private Set<Integer> resolveCollectionIdsForAsset(String assetKey) {
        Set<Integer> ids = assetCollectionIdsByAsset.get(assetKey);
        if (ids != null && !ids.isEmpty()) {
            return new HashSet<>(ids);
        }
        return Collections.emptySet();
    }

    private Set<Integer> resolveCollectionIdsForDevice() {
        if (StringUtils.isBlank(deviceId)) {
            return Collections.emptySet();
        }
        List<ApiCollection> collections = ApiCollectionsDao.instance.findAll(
                Filters.regex(ApiCollection.HOST_NAME, "^" + Pattern.quote(deviceId) + "\\."),
                Projections.include(Constants.ID)
        );
        return collections.stream().map(ApiCollection::getId).collect(Collectors.toSet());
    }

    private int countViolationsForResource(int collectionId, String resourceName) {
        if (StringUtils.isBlank(resourceName)) {
            return 0;
        }
        List<ApiInfo> infos = ApiInfoDao.instance.findAll(
                Filters.and(
                        Filters.eq(ApiInfo.ID_API_COLLECTION_ID, collectionId),
                        Filters.regex(ApiInfo.ID_URL, resourceName, "i")
                ),
                Projections.include(ApiInfo.VIOLATIONS)
        );
        int total = 0;
        for (ApiInfo info : infos) {
            total += sumViolations(info.getViolations());
        }
        return total;
    }

    private static int sumViolations(Map<String, Integer> violations) {
        if (violations == null) {
            return 0;
        }
        return violations.values().stream().mapToInt(Integer::intValue).sum();
    }

    private static String mapRiskLevel(McpAuditInfo row) {
        ComponentRiskAnalysis analysis = row.getComponentRiskAnalysis();
        if (analysis != null && analysis.getIsComponentMalicious()) {
            return "critical";
        }
        if (analysis != null && analysis.getHasPrivilegedAccess()) {
            return "high";
        }
        if (McpAuditInfo.REMARKS_REJECTED.equals(row.getRemarks())) {
            return "high";
        }
        return "medium";
    }

    private Map<String, String> fetchTestNames(List<TestingRunIssues> issues) {
        Set<String> ids = new HashSet<>();
        for (TestingRunIssues issue : issues) {
            if (issue.getId() != null && issue.getId().getTestSubCategory() != null
                    && !issue.getId().getTestSubCategory().startsWith("http")) {
                ids.add(issue.getId().getTestSubCategory());
            }
        }
        Map<String, String> names = new HashMap<>();
        if (ids.isEmpty()) {
            return names;
        }
        List<YamlTemplate> templates = YamlTemplateDao.instance.findAll(
                Filters.in("_id", ids),
                Projections.include(YamlTemplate.INFO)
        );
        for (YamlTemplate t : templates) {
            if (t != null && t.getInfo() != null) {
                Info info = t.getInfo();
                if (StringUtils.isNotBlank(info.getName())) {
                    names.put(t.getId(), info.getName());
                }
            }
        }
        return names;
    }

    private Set<Integer> getDemoCollections() {
        Set<Integer> demoCollections = new HashSet<>(UsageMetricCalculator.getDeactivated());
        ApiCollection juiceshop = ApiCollectionsDao.instance.findByName("juice_shop_demo");
        if (juiceshop != null) {
            demoCollections.add(juiceshop.getId());
        }
        return demoCollections;
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (StringUtils.isNotBlank(v) && !"-".equals(v.trim())) {
                return v.trim();
            }
        }
        return null;
    }

    private static String stringVal(Object o) {
        return o != null ? String.valueOf(o) : null;
    }

    private static BasicDBObject toAssetTreeRow(AssetAggregate agg, List<String> path) {
        BasicDBObject row = new BasicDBObject();
        row.put("path", path);
        row.put("name", agg.displayName);
        row.put("type", agg.type);
        if (StringUtils.isNotBlank(agg.assetTagValue)) {
            row.put("assetTagValue", agg.assetTagValue);
        }
        row.put("riskScore", AgenticObserveUtil.roundRiskScore(agg.maxRisk));
        if (hasAnyViolation(agg.violations)) {
            row.put("violations", toViolationsObject(agg.violations));
        }
        if (path.size() == 1) {
            row.put("endpointCount", agg.endpointCount);
            if (agg.apiInfoCount > 0) {
                row.put("aiInteractions", agg.apiInfoCount);
            }
            row.put("groups", toGroupsList(agg.teamCounts));
            row.put("deviceCount", agg.deviceIds.size());
            row.put("lastSeen", agg.maxTraffic);
            if (agg.skillCount > 0) {
                row.put("skillCount", agg.skillCount);
            }
        } else {
            row.put("endpoint", agg.displayName);
            if (hasAnyViolation(agg.violations)) {
                row.put("violations", toViolationsObject(agg.violations));
            } else {
                row.put("violations", null);
            }
        }
        return row;
    }

    private static BasicDBObject toAssetFlatRow(AssetAggregate agg) {
        BasicDBObject row = new BasicDBObject();
        row.put("id", agg.id);
        row.put("name", agg.displayName);
        row.put("type", agg.type);
        row.put("riskScore", AgenticObserveUtil.roundRiskScore(agg.maxRisk));
        if (hasAnyViolation(agg.violations)) {
            row.put("violations", toViolationsObject(agg.violations));
        }
        row.put("skillCount", agg.skillCount);
        row.put("toolCount", 0);
        row.put("deviceCount", agg.deviceIds.size());
        row.put("lastSeen", agg.maxTraffic);
        row.put("collectionIds", new ArrayList<>(agg.collectionIds));
        if (!agg.mcpServerNames.isEmpty()) {
            row.put("mcpServers", new ArrayList<>(agg.mcpServerNames));
        }
        if (StringUtils.isNotBlank(agg.assetTagValue)) {
            row.put("assetTagValue", agg.assetTagValue);
        }
        return row;
    }

    private static List<BasicDBObject> buildDeviceRows(AssetAggregate agg, Map<String, ModuleInfo> deviceModules) {
        List<BasicDBObject> rows = new ArrayList<>();
        for (String devId : agg.deviceIds) {
            BasicDBObject row = new BasicDBObject();
            row.put("deviceId", devId);
            row.put("endpoint", devId);
            row.put("os", AgenticObserveUtil.inferOsFromDeviceId(devId));
            row.put("riskScore", AgenticObserveUtil.roundRiskScore(agg.maxRisk));
            row.put("lastSeen", agg.maxTraffic);
            ModuleInfo module = deviceModules.get(devId);
            if (module != null && module.getAdditionalData() != null) {
                Map<String, Object> ad = module.getAdditionalData();
                row.put("username", firstNonBlank(
                        stringVal(ad.get("username")),
                        stringVal(ad.get("userName")),
                        stringVal(ad.get("user")),
                        stringVal(ad.get("email"))
                ));
            }
            rows.add(row);
        }
        return rows;
    }

    private static List<BasicDBObject> toGroupsList(Map<String, Integer> teamCounts) {
        List<BasicDBObject> groups = new ArrayList<>();
        for (Map.Entry<String, Integer> e : teamCounts.entrySet()) {
            if (StringUtils.isBlank(e.getKey()) || e.getValue() == null || e.getValue() <= 0) {
                continue;
            }
            BasicDBObject g = new BasicDBObject();
            g.put("name", e.getKey());
            g.put("count", e.getValue());
            groups.add(g);
        }
        return groups;
    }

    private static boolean hasAnyViolation(Map<String, Integer> v) {
        return v != null && v.values().stream().anyMatch(c -> c != null && c > 0);
    }

    private static class AssetAggregate {
        final String id;
        final String displayName;
        final String type;
        String assetTagValue;
        final Set<Integer> collectionIds = new HashSet<>();
        final Set<String> deviceIds = new HashSet<>();
        final Set<String> mcpServerNames = new LinkedHashSet<>();
        final Map<String, Integer> teamCounts = new HashMap<>();
        final Map<String, Integer> violations = AgenticObserveUtil.emptyViolations();
        double maxRisk;
        int maxTraffic;
        int endpointCount;
        int skillCount;
        int apiInfoCount;

        AssetAggregate(String id, String rawName, String type) {
            this.id = id;
            this.displayName = AgenticObserveUtil.formatDisplayName(rawName);
            this.type = type;
        }
    }
}
