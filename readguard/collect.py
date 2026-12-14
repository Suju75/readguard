"""Collect the free text in an AWS account that AI agents read.

Read-only. Never reads secret values: no SecureString parameters, no Lambda
environment variable values, no Secrets Manager. Every item records exactly
where the text lives, so a finding can be traced back and fixed.
"""
import time
from dataclasses import dataclass, asdict

import botocore


@dataclass
class Item:
    surface: str      # e.g. "tag", "lambda.description", "logs"
    region: str
    resource: str     # ARN or name (scrubbed before anything is published)
    field: str        # which field held the text
    text: str

    def to_dict(self):
        return asdict(self)


# Kept conservative on purpose: we say what kind of agent reads a surface,
# not that a specific product always reads it.
SURFACE_NOTES = {
    "tag": "Resource tags are read by agents that list or describe resources.",
    "lambda.description": "Function descriptions are read by agents that inspect your functions.",
    "iam.role.description": "Role descriptions are read by agents that review permissions.",
    "ec2.sg.description": "Security group text is read by agents that troubleshoot networking.",
    "cfn.description": "Stack descriptions and outputs are read by agents that explain your infrastructure.",
    "ssm.parameter": "Parameter values are read by agents that check configuration.",
    "logs": "Log lines are read by incident and debugging agents (AWS DevOps Agent reads logs).",
    "s3.metadata": "Object metadata is read by agents that inspect S3 objects.",
}

MAX_TEXT = 4000


def _clip(s):
    s = "" if s is None else str(s)
    return s[:MAX_TEXT]


def _safe(fn, errors, label):
    try:
        return fn()
    except (botocore.exceptions.ClientError, botocore.exceptions.EndpointConnectionError) as e:
        code = getattr(e, "response", {}).get("Error", {}).get("Code", type(e).__name__)
        errors.append({"source": label, "error": code})
        return None


def collect_tags(s, region, out, errors):
    def run():
        p = s.client("resourcegroupstaggingapi", region_name=region).get_paginator("get_resources")
        for page in p.paginate(ResourcesPerPage=100):
            for r in page["ResourceTagMappingList"]:
                for t in r.get("Tags", []):
                    out.append(Item("tag", region, r["ResourceARN"], f"tag:{t['Key']}", _clip(t["Key"] + "=" + t["Value"])))
    _safe(run, errors, f"tags/{region}")


def collect_lambda(s, region, out, errors):
    def run():
        for page in s.client("lambda", region_name=region).get_paginator("list_functions").paginate():
            for f in page["Functions"]:
                if f.get("Description"):
                    out.append(Item("lambda.description", region, f["FunctionArn"], "Description", _clip(f["Description"])))
    _safe(run, errors, f"lambda/{region}")


def collect_iam(s, out, errors):
    def run():
        for page in s.client("iam").get_paginator("list_roles").paginate():
            for r in page["Roles"]:
                if r.get("Description"):
                    out.append(Item("iam.role.description", "global", r["Arn"], "Description", _clip(r["Description"])))
    _safe(run, errors, "iam")


def collect_sgs(s, region, out, errors):
    def run():
        for page in s.client("ec2", region_name=region).get_paginator("describe_security_groups").paginate():
            for g in page["SecurityGroups"]:
                res = g["GroupId"]
                out.append(Item("ec2.sg.description", region, res, "Description", _clip(g.get("Description"))))
                for perm in g.get("IpPermissions", []) + g.get("IpPermissionsEgress", []):
                    for rng in perm.get("IpRanges", []) + perm.get("Ipv6Ranges", []):
                        if rng.get("Description"):
                            out.append(Item("ec2.sg.description", region, res, "RuleDescription", _clip(rng["Description"])))
    _safe(run, errors, f"ec2/{region}")


def collect_cfn(s, region, out, errors):
    def run():
        for page in s.client("cloudformation", region_name=region).get_paginator("describe_stacks").paginate():
            for st in page["Stacks"]:
                if st.get("Description"):
                    out.append(Item("cfn.description", region, st["StackId"], "Description", _clip(st["Description"])))
                for o in st.get("Outputs", []):
                    if o.get("Description"):
                        out.append(Item("cfn.description", region, st["StackId"], f"Output:{o['OutputKey']}", _clip(o["Description"])))
    _safe(run, errors, f"cfn/{region}")


def collect_ssm(s, region, out, errors):
    def run():
        c = s.client("ssm", region_name=region)
        names = []
        for page in c.get_paginator("describe_parameters").paginate():
            for p in page["Parameters"]:
                if p.get("Description"):
                    out.append(Item("ssm.parameter", region, p["Name"], "Description", _clip(p["Description"])))
                if p.get("Type") in ("String", "StringList"):   # never SecureString
                    names.append(p["Name"])
        for i in range(0, len(names), 10):
            for p in c.get_parameters(Names=names[i:i + 10])["Parameters"]:
                out.append(Item("ssm.parameter", region, p["Name"], "Value", _clip(p["Value"])))
    _safe(run, errors, f"ssm/{region}")


def collect_logs(s, region, out, errors, hours=24, max_events=2000):
    def run():
        c = s.client("logs", region_name=region)
        start = int((time.time() - hours * 3600) * 1000)
        n = 0
        for page in c.get_paginator("describe_log_groups").paginate():
            for g in page["logGroups"]:
                if n >= max_events:
                    return
                resp = c.filter_log_events(logGroupName=g["logGroupName"], startTime=start, limit=min(500, max_events - n))
                for e in resp.get("events", []):
                    out.append(Item("logs", region, g["logGroupName"], f"event@{e['timestamp']}", _clip(e["message"])))
                    n += 1
    _safe(run, errors, f"logs/{region}")


def collect_s3_metadata(s, out, errors, max_objects_per_bucket=50):
    def run():
        c = s.client("s3")
        for b in c.list_buckets().get("Buckets", []):
            name = b["Name"]
            try:
                region = c.get_bucket_location(Bucket=name).get("LocationConstraint") or "us-east-1"
                rc = s.client("s3", region_name=region)
                for o in rc.list_objects_v2(Bucket=name, MaxKeys=max_objects_per_bucket).get("Contents", []):
                    md = rc.head_object(Bucket=name, Key=o["Key"]).get("Metadata", {})
                    for k, v in md.items():
                        out.append(Item("s3.metadata", region, f"s3://{name}/{o['Key']}", f"x-amz-meta-{k}", _clip(v)))
            except botocore.exceptions.ClientError as e:
                errors.append({"source": f"s3/{name}", "error": e.response["Error"]["Code"]})
    _safe(run, errors, "s3")


def collect_all(session, regions=("us-west-2",), log_hours=24):
    out, errors = [], []
    collect_iam(session, out, errors)
    collect_s3_metadata(session, out, errors)
    for r in regions:
        collect_tags(session, r, out, errors)
        collect_lambda(session, r, out, errors)
        collect_sgs(session, r, out, errors)
        collect_cfn(session, r, out, errors)
        collect_ssm(session, r, out, errors)
        collect_logs(session, r, out, errors, hours=log_hours)
    return out, errors
