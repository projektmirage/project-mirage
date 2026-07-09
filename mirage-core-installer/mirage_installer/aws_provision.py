"""Provisioning AWS (VPC par défaut, Security Group, EC2) pour le mode 'aws' du wizard.

Principe de moindre exposition réseau : le Security Group créé n'autorise jamais
0.0.0.0/0 — seuls le CIDR admin (SSH) et le CIDR de VM1 (syslog) sont ouverts.
Postgres/Grafana ne sont jamais exposés dans le Security Group (ils restent bind
sur 127.0.0.1 côté Docker, accessibles uniquement via tunnel SSH).
"""
import time
from dataclasses import dataclass
from pathlib import Path

import boto3

from .ssh_target import DeployTarget

# Paramètre SSM public officiel Debian (release 13 "trixie", amd64).
# Si ce paramètre change ou n'est pas disponible dans la région choisie, le wizard
# retombe sur une saisie manuelle de l'AMI ID.
DEBIAN_AMI_SSM_PARAM = "/aws/service/debian/release/13/latest/amd64"


@dataclass
class AwsProvisionResult:
    instance_id: str
    security_group_id: str
    key_pair_name: str
    private_ip: str
    public_ip: str


def resolve_debian_ami(region: str) -> str | None:
    ssm = boto3.client("ssm", region_name=region)
    try:
        resp = ssm.get_parameter(Name=DEBIAN_AMI_SSM_PARAM)
        return resp["Parameter"]["Value"]
    except Exception:
        return None


def import_key_pair(region: str, key_name: str, public_key_path: Path) -> str:
    ec2 = boto3.client("ec2", region_name=region)
    ec2.import_key_pair(
        KeyName=key_name,
        PublicKeyMaterial=public_key_path.read_bytes(),
    )
    return key_name


def create_security_group(
    region: str, vpc_id: str, name: str, admin_cidr: str, vm1_cidr: str, vm1_ports: list[int]
) -> str:
    """vm1_ports : ports TCP à ouvrir depuis vm1_cidr (typiquement le port stunnel-server et
    celui de file-intake — jamais le port syslog en clair, qui n'est plus publié du tout)."""
    ec2 = boto3.client("ec2", region_name=region)
    sg = ec2.create_security_group(
        GroupName=name,
        Description="Mission Mirage Core — accès restreint (généré par mirage-core-installer)",
        VpcId=vpc_id,
    )
    sg_id = sg["GroupId"]

    permissions = [
        {
            "IpProtocol": "tcp",
            "FromPort": 22,
            "ToPort": 22,
            "IpRanges": [{"CidrIp": admin_cidr, "Description": "SSH admin"}],
        },
    ]
    for port in vm1_ports:
        permissions.append(
            {
                "IpProtocol": "tcp",
                "FromPort": port,
                "ToPort": port,
                "IpRanges": [{"CidrIp": vm1_cidr, "Description": "Flux VM1 (TLS)"}],
            }
        )

    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=permissions)
    return sg_id


def default_vpc_id(region: str) -> str:
    ec2 = boto3.client("ec2", region_name=region)
    resp = ec2.describe_vpcs(Filters=[{"Name": "is-default", "Values": ["true"]}])
    if not resp["Vpcs"]:
        raise RuntimeError(
            "Aucun VPC par défaut trouvé dans cette région — indiquez un VPC/subnet existant."
        )
    return resp["Vpcs"][0]["VpcId"]


def provision_instance(
    region: str,
    instance_type: str,
    ami_id: str,
    key_name: str,
    security_group_id: str,
    instance_name: str,
) -> AwsProvisionResult:
    ec2 = boto3.client("ec2", region_name=region)

    run_resp = ec2.run_instances(
        ImageId=ami_id,
        InstanceType=instance_type,
        KeyName=key_name,
        MinCount=1,
        MaxCount=1,
        SecurityGroupIds=[security_group_id],
        TagSpecifications=[
            {
                "ResourceType": "instance",
                "Tags": [{"Key": "Name", "Value": instance_name}],
            }
        ],
        MetadataOptions={"HttpTokens": "required"},  # IMDSv2 uniquement
    )
    instance_id = run_resp["Instances"][0]["InstanceId"]

    waiter = ec2.get_waiter("instance_running")
    waiter.wait(InstanceIds=[instance_id])

    # Laisse le temps au service SSH de démarrer après le passage en "running".
    time.sleep(15)

    desc = ec2.describe_instances(InstanceIds=[instance_id])
    inst = desc["Reservations"][0]["Instances"][0]

    return AwsProvisionResult(
        instance_id=instance_id,
        security_group_id=security_group_id,
        key_pair_name=key_name,
        private_ip=inst["PrivateIpAddress"],
        public_ip=inst.get("PublicIpAddress", ""),
    )


def to_deploy_target(result: AwsProvisionResult, ssh_key_path: Path, ssh_user: str = "admin") -> DeployTarget:
    return DeployTarget(
        is_local=False,
        listen_bind_ip=result.private_ip,
        ssh_host=result.public_ip,
        ssh_user=ssh_user,
        ssh_key_path=ssh_key_path,
    )
