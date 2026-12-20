package vanguard.terraform.network_test

import data.vanguard.terraform.network

test_deny_open_ssh if {
    result := network.deny with input as {
        "resource": {
            "aws_security_group": {
                "bad": {
                    "ingress": [{"from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}]
                }
            }
        }
    }
    count(result) == 1
}

test_allow_restricted_ssh if {
    result := network.deny with input as {
        "resource": {
            "aws_security_group": {
                "good": {
                    "ingress": [{"from_port": 22, "to_port": 22, "cidr_blocks": ["10.0.0.0/8"]}]
                }
            }
        }
    }
    count(result) == 0
}
