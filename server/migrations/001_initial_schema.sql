CREATE TABLE parents (
    parent_id CHAR(32) NOT NULL PRIMARY KEY,
    username VARCHAR NOT NULL UNIQUE,
    password_hash VARCHAR NOT NULL
);

CREATE TABLE children (
    child_id CHAR(32) NOT NULL PRIMARY KEY,
    display_name VARCHAR NOT NULL,
    parent_id CHAR(32) NOT NULL,
    FOREIGN KEY (parent_id) REFERENCES parents (parent_id)
);


CREATE TABLE devices (
    device_id CHAR(32) NOT NULL PRIMARY KEY,
    display_name VARCHAR NOT NULL,
    child_id CHAR(32) NOT NULL,
    FOREIGN KEY (child_id) REFERENCES children (child_id)
);
