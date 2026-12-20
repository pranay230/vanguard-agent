package vanguard.terraform.network

# Deny unrestricted SSH/RDP ingress from 0.0.0.0/0
deny contains msg if {
    resource := input.resource.aws_security_group[name]
    ingress := resource.ingress[_]
    cidr := ingress.cidr_blocks[_]
    cidr == "0.0.0.0/0"
    ingress.from_port <= 22
    ingress.to_port >= 22
    msg := sprintf("VGD-NET-001: aws_security_group.%s allows SSH (port 22) from 0.0.0.0/0", [name])
}

deny contains msg if {
    resource := input.resource.aws_security_group[name]
    ingress := resource.ingress[_]
    cidr := ingress.cidr_blocks[_]
    cidr == "0.0.0.0/0"
    ingress.from_port <= 3389
    ingress.to_port >= 3389
    msg := sprintf("VGD-NET-002: aws_security_group.%s allows RDP (port 3389) from 0.0.0.0/0", [name])
}

# Deny unrestricted database ingress from 0.0.0.0/0
deny contains msg if {
    db_ports := {5432, 3306, 1433, 6379, 27017}
    resource := input.resource.aws_security_group[name]
    ingress := resource.ingress[_]
    cidr := ingress.cidr_blocks[_]
    cidr == "0.0.0.0/0"
    port := db_ports[_]
    ingress.from_port <= port
    ingress.to_port >= port
    msg := sprintf("VGD-NET-003: aws_security_group.%s allows database port %d from 0.0.0.0/0", [name, port])
}
