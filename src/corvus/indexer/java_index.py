"""Java declarations, conservative call resolution, and source-level targets."""

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
import re
from textwrap import dedent
from typing import Any, Iterator

import tree_sitter_java
from tree_sitter import Language, Node, Parser

from . import _Index
from ..models import SymbolRecord, java_symbol_id


_JAVA = Language(tree_sitter_java.language())
_TYPES = {"class_declaration", "interface_declaration", "enum_declaration", "record_declaration"}
_METHODS = {"method_declaration", "constructor_declaration", "compact_constructor_declaration"}
_COMMENTS = {"line_comment", "block_comment"}
_PRIMITIVES = set("boolean byte short char int long float double void".split())
_WIDENING = {
    "byte": {"short", "int", "long", "float", "double"},
    "short": {"int", "long", "float", "double"},
    "char": {"int", "long", "float", "double"},
    "int": {"long", "float", "double"},
    "long": {"float", "double"},
    "float": {"double"},
}
_STRING = "java.lang.String"
_PROCESS_BUILDER = "java.lang.ProcessBuilder"
_RUNTIME = "java.lang.Runtime"
_JAVA_LANG = {
    f"java.lang.{name}" for name in (
        "Boolean", "Byte", "Character", "Class", "Double", "Enum", "Exception", "Float",
        "IllegalArgumentException", "IllegalStateException", "Integer", "Long", "Math", "Number",
        "Object", "Process", "ProcessBuilder", "Record", "Runnable", "Runtime", "RuntimeException",
        "Short", "String", "StringBuilder", "System", "Throwable",
    )
}

_WEB_MAPPINGS = {"GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping", "RequestMapping"}
_FRAMEWORK_TYPES = {
    *{f"{root}.{name}" for root in ("javax", "jakarta") for name in (
        "servlet.Filter", "servlet.http.HttpServlet", "servlet.http.HttpServletRequest",
        "servlet.http.HttpServletResponse", "servlet.ServletResponse",
        "ws.rs.Path", "ws.rs.GET", "ws.rs.POST", "ws.rs.PUT", "ws.rs.DELETE", "ws.rs.PATCH",
        "persistence.EntityManager", "validation.ConstraintValidatorContext",
        "xml.bind.JAXBContext", "xml.bind.Unmarshaller",
    )},
    *{f"org.springframework.web.bind.annotation.{name}" for name in _WEB_MAPPINGS | {"RestController"}},
    "org.springframework.stereotype.Controller",
    "org.springframework.web.servlet.HandlerInterceptor",
    "org.springframework.web.servlet.config.annotation.WebMvcConfigurer",
    "org.springframework.web.cors.CorsConfigurationSource",
    "org.springframework.web.multipart.MultipartFile",
    "org.springframework.web.servlet.view.RedirectView",
    "org.springframework.http.HttpHeaders",
    "org.springframework.http.converter.HttpMessageConverter",
    "org.springframework.http.converter.AbstractHttpMessageConverter",
    "org.apache.dubbo.config.annotation.DubboService",
    "org.springframework.kafka.annotation.KafkaListener",
    "org.springframework.amqp.rabbit.annotation.RabbitListener",
    "org.springframework.scheduling.annotation.Scheduled",
    "org.springframework.remoting.caucho.HessianServiceExporter",
    "org.aspectj.lang.annotation.Aspect",
    "org.apache.ibatis.plugin.Interceptor",
    "com.baomidou.mybatisplus.extension.plugins.inner.TenantLineInnerInterceptor",
    "org.springframework.security.web.SecurityFilterChain",
    "org.springframework.security.config.annotation.web.configuration.WebSecurityConfigurerAdapter",
    "org.apache.shiro.spring.web.ShiroFilterFactoryBean",
    "org.apache.shiro.mgt.SecurityManager",
    "com.fasterxml.jackson.databind.jsontype.PolymorphicTypeValidator",
    "com.fasterxml.jackson.databind.jsontype.BasicPolymorphicTypeValidator",
    "java.io.ObjectInputFilter",
    "javax.net.ssl.X509TrustManager",
    "javax.net.ssl.HostnameVerifier",
    "javax.websocket.OnMessage",
    "jakarta.websocket.OnMessage",
    "io.netty.channel.ChannelInboundHandler",
    "io.netty.channel.ChannelInboundHandlerAdapter",
    "io.netty.channel.SimpleChannelInboundHandler",
    "org.springframework.graphql.data.method.annotation.QueryMapping",
    "org.springframework.graphql.data.method.annotation.MutationMapping",
    "org.springframework.graphql.data.method.annotation.SubscriptionMapping",
    "com.opensymphony.xwork2.ActionSupport",
    *{f"org.apache.ibatis.annotations.{name}{suffix}" for name in (
        "Select", "Insert", "Update", "Delete",
    ) for suffix in ("", "Provider")},
}

_SINKS = {
    # Command injection / RCE
    (_RUNTIME, "exec"): "cmd_injection",
    (_PROCESS_BUILDER, "<init>"): "cmd_injection",
    (_PROCESS_BUILDER, "command"): "cmd_injection",
    (_PROCESS_BUILDER, "start"): "cmd_injection",
    ("org.apache.commons.exec.CommandLine", "parse"): "cmd_injection",
    # Deserialization
    ("java.io.ObjectInputStream", "readObject"): "deserialization",
    ("java.io.ObjectInputStream", "readUnshared"): "deserialization",
    ("java.beans.XMLDecoder", "readObject"): "deserialization",
    ("com.alibaba.fastjson.JSON", "parse"): "deserialization",
    ("com.alibaba.fastjson.JSON", "parseObject"): "deserialization",
    ("com.alibaba.fastjson2.JSON", "parse"): "deserialization",
    ("com.alibaba.fastjson2.JSON", "parseObject"): "deserialization",
    ("com.fasterxml.jackson.databind.ObjectMapper", "readValue"): "deserialization",
    ("com.fasterxml.jackson.databind.ObjectMapper", "enableDefaultTyping"): "deserialization",
    ("com.fasterxml.jackson.databind.ObjectMapper", "activateDefaultTyping"): "deserialization",
    ("org.yaml.snakeyaml.Yaml", "load"): "deserialization",
    ("org.yaml.snakeyaml.Yaml", "loadAll"): "deserialization",
    ("org.yaml.snakeyaml.Yaml", "loadAs"): "deserialization",
    ("com.caucho.hessian.io.HessianInput", "readObject"): "deserialization",
    ("com.caucho.hessian.io.Hessian2Input", "readObject"): "deserialization",
    ("com.thoughtworks.xstream.XStream", "fromXML"): "deserialization",
    ("com.esotericsoftware.kryo.Kryo", "readObject"): "deserialization",
    ("com.esotericsoftware.kryo.Kryo", "readClassAndObject"): "deserialization",
    ("org.springframework.util.SerializationUtils", "deserialize"): "deserialization",
    ("org.apache.commons.lang3.SerializationUtils", "deserialize"): "deserialization",
    # SQL injection (MyBatis ${} is also emitted as `sqli_dynamic_concat` by mybatis_index.py)
    ("java.sql.Statement", "execute"): "sql_injection",
    ("java.sql.Statement", "executeQuery"): "sql_injection",
    ("java.sql.Statement", "executeUpdate"): "sql_injection",
    ("java.sql.Statement", "executeLargeUpdate"): "sql_injection",
    ("java.sql.Statement", "addBatch"): "sql_injection",
    ("java.sql.Connection", "prepareStatement"): "sql_injection",
    ("java.sql.Connection", "prepareCall"): "sql_injection",
    ("org.springframework.jdbc.core.JdbcTemplate", "query"): "sql_injection",
    ("org.springframework.jdbc.core.JdbcTemplate", "queryForObject"): "sql_injection",
    ("org.springframework.jdbc.core.JdbcTemplate", "queryForList"): "sql_injection",
    ("org.springframework.jdbc.core.JdbcTemplate", "queryForMap"): "sql_injection",
    ("org.springframework.jdbc.core.JdbcTemplate", "execute"): "sql_injection",
    ("org.springframework.jdbc.core.JdbcTemplate", "update"): "sql_injection",
    ("org.springframework.jdbc.core.JdbcTemplate", "batchUpdate"): "sql_injection",
    ("org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate", "query"): "sql_injection",
    ("org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate", "queryForObject"): "sql_injection",
    ("org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate", "queryForList"): "sql_injection",
    ("org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate", "execute"): "sql_injection",
    ("org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate", "update"): "sql_injection",
    ("javax.persistence.EntityManager", "createNativeQuery"): "sql_injection",
    ("javax.persistence.EntityManager", "createQuery"): "sql_injection",
    ("jakarta.persistence.EntityManager", "createNativeQuery"): "sql_injection",
    ("jakarta.persistence.EntityManager", "createQuery"): "sql_injection",
    ("org.hibernate.Session", "createSQLQuery"): "sql_injection",
    ("org.hibernate.Session", "createNativeQuery"): "sql_injection",
    ("org.hibernate.Session", "createQuery"): "sql_injection",
    ("com.baomidou.mybatisplus.core.conditions.query.QueryWrapper", "apply"): "sql_injection",
    ("com.baomidou.mybatisplus.core.conditions.query.QueryWrapper", "last"): "sql_injection",
    ("com.baomidou.mybatisplus.core.conditions.query.QueryWrapper", "inSql"): "sql_injection",
    ("com.baomidou.mybatisplus.core.conditions.query.QueryWrapper", "notInSql"): "sql_injection",
    ("com.baomidou.mybatisplus.core.conditions.query.QueryWrapper", "exists"): "sql_injection",
    ("com.baomidou.mybatisplus.core.conditions.query.QueryWrapper", "notExists"): "sql_injection",
    ("com.baomidou.mybatisplus.core.conditions.query.QueryWrapper", "having"): "sql_injection",
    ("com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper", "apply"): "sql_injection",
    ("com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper", "last"): "sql_injection",
    ("com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper", "inSql"): "sql_injection",
    ("com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper", "notInSql"): "sql_injection",
    ("com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper", "exists"): "sql_injection",
    ("com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper", "notExists"): "sql_injection",
    ("com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper", "having"): "sql_injection",
    ("com.baomidou.mybatisplus.core.conditions.update.UpdateWrapper", "apply"): "sql_injection",
    ("com.baomidou.mybatisplus.core.conditions.update.UpdateWrapper", "last"): "sql_injection",
    ("com.baomidou.mybatisplus.core.conditions.update.UpdateWrapper", "setSql"): "sql_injection",
    # File I/O, path traversal, upload, ZipSlip
    ("java.nio.file.Files", "readAllBytes"): "file_read",
    ("java.nio.file.Files", "readString"): "file_io",
    ("java.nio.file.Files", "readAllLines"): "file_io",
    ("java.nio.file.Files", "lines"): "file_io",
    ("java.nio.file.Files", "newInputStream"): "file_io",
    ("java.nio.file.Files", "newBufferedReader"): "file_io",
    ("java.nio.file.Files", "copy"): "file_io",
    ("java.nio.file.Files", "move"): "file_io",
    ("java.nio.file.Files", "write"): "file_io",
    ("java.nio.file.Files", "writeString"): "file_io",
    ("java.nio.file.Files", "newOutputStream"): "file_io",
    ("java.nio.file.Files", "newBufferedWriter"): "file_io",
    ("java.nio.file.Files", "delete"): "file_io",
    ("java.nio.file.Files", "deleteIfExists"): "file_io",
    ("java.io.FileInputStream", "<init>"): "file_io",
    ("java.io.FileOutputStream", "<init>"): "file_io",
    ("java.io.FileReader", "<init>"): "file_io",
    ("java.io.FileWriter", "<init>"): "file_io",
    ("java.io.RandomAccessFile", "<init>"): "file_io",
    ("org.apache.commons.io.FileUtils", "readFileToString"): "file_io",
    ("org.apache.commons.io.FileUtils", "readFileToByteArray"): "file_io",
    ("org.apache.commons.io.FileUtils", "writeStringToFile"): "file_io",
    ("org.apache.commons.io.FileUtils", "writeByteArrayToFile"): "file_io",
    ("org.apache.commons.io.FileUtils", "copyInputStreamToFile"): "file_io",
    ("org.apache.commons.io.FileUtils", "forceDelete"): "file_io",
    ("org.springframework.core.io.ResourceLoader", "getResource"): "file_read",
    ("org.springframework.web.multipart.MultipartFile", "transferTo"): "file_upload",
    ("java.util.zip.ZipInputStream", "getNextEntry"): "zip_slip",
    # SSRF / Network
    ("java.net.URL", "openConnection"): "network",
    ("java.net.URL", "openStream"): "network",
    ("java.net.http.HttpClient", "send"): "network",
    ("java.net.http.HttpClient", "sendAsync"): "network",
    ("org.apache.http.client.HttpClient", "execute"): "network",
    ("org.apache.http.impl.client.CloseableHttpClient", "execute"): "network",
    ("org.apache.hc.client5.http.impl.classic.CloseableHttpClient", "execute"): "network",
    ("okhttp3.OkHttpClient", "newCall"): "network",
    ("org.springframework.web.client.RestTemplate", "getForObject"): "network",
    ("org.springframework.web.client.RestTemplate", "getForEntity"): "network",
    ("org.springframework.web.client.RestTemplate", "postForObject"): "network",
    ("org.springframework.web.client.RestTemplate", "postForEntity"): "network",
    ("org.springframework.web.client.RestTemplate", "exchange"): "network",
    ("org.springframework.web.client.RestTemplate", "execute"): "network",
    ("org.springframework.web.reactive.function.client.WebClient", "get"): "network",
    ("org.springframework.web.reactive.function.client.WebClient", "post"): "network",
    ("org.springframework.web.reactive.function.client.WebClient", "method"): "network",
    ("org.jsoup.Jsoup", "connect"): "network",
    ("cn.hutool.http.HttpUtil", "get"): "network",
    ("cn.hutool.http.HttpUtil", "post"): "network",
    ("cn.hutool.http.HttpUtil", "createGet"): "network",
    ("cn.hutool.http.HttpUtil", "createPost"): "network",
    ("cn.hutool.http.HttpUtil", "downloadBytes"): "network",
    # Expression / script / template injection (SpEL / OGNL / MVEL / Groovy / SSTI / Text4Shell)
    ("javax.script.ScriptEngine", "eval"): "script_eval",
    ("org.springframework.expression.spel.standard.SpelExpressionParser", "parseExpression"): "script_eval",
    ("org.springframework.expression.ExpressionParser", "parseExpression"): "script_eval",
    ("ognl.Ognl", "getValue"): "script_eval",
    ("ognl.Ognl", "setValue"): "script_eval",
    ("ognl.Ognl", "parseExpression"): "script_eval",
    ("org.mvel2.MVEL", "eval"): "script_eval",
    ("org.mvel2.MVEL", "evalToString"): "script_eval",
    ("org.mvel2.MVEL", "evalToBoolean"): "script_eval",
    ("org.mvel2.MVEL", "compileExpression"): "script_eval",
    ("groovy.lang.GroovyShell", "evaluate"): "script_eval",
    ("groovy.lang.GroovyShell", "parse"): "script_eval",
    ("groovy.lang.GroovyClassLoader", "parseClass"): "script_eval",
    ("org.apache.velocity.app.Velocity", "evaluate"): "script_eval",
    ("org.apache.velocity.app.VelocityEngine", "evaluate"): "script_eval",
    ("freemarker.template.Template", "<init>"): "script_eval",
    ("javax.validation.ConstraintValidatorContext", "buildConstraintViolationWithTemplate"): "script_eval",
    ("jakarta.validation.ConstraintValidatorContext", "buildConstraintViolationWithTemplate"): "script_eval",
    ("org.apache.commons.jexl3.JexlEngine", "createExpression"): "script_eval",
    ("org.apache.commons.jexl3.JexlEngine", "createScript"): "script_eval",
    ("org.apache.commons.text.StringSubstitutor", "replace"): "script_eval",
    # XXE
    ("javax.xml.parsers.DocumentBuilder", "parse"): "xxe",
    ("javax.xml.parsers.SAXParser", "parse"): "xxe",
    ("javax.xml.stream.XMLInputFactory", "createXMLStreamReader"): "xxe",
    ("javax.xml.stream.XMLInputFactory", "createXMLEventReader"): "xxe",
    ("javax.xml.transform.Transformer", "transform"): "xxe",
    ("javax.xml.validation.Validator", "validate"): "xxe",
    ("org.dom4j.io.SAXReader", "read"): "xxe",
    ("org.dom4j.DocumentHelper", "parseText"): "xxe",
    ("org.jdom2.input.SAXBuilder", "build"): "xxe",
    ("org.jdom.input.SAXBuilder", "build"): "xxe",
    ("javax.xml.bind.Unmarshaller", "unmarshal"): "xxe",
    ("jakarta.xml.bind.Unmarshaller", "unmarshal"): "xxe",
    ("org.xml.sax.XMLReader", "parse"): "xxe",
    # JNDI & JDBC URL injection
    ("javax.naming.InitialContext", "lookup"): "jndi",
    ("javax.naming.InitialContext", "doLookup"): "jndi",
    ("javax.naming.Context", "lookup"): "jndi",
    ("org.springframework.jndi.JndiTemplate", "lookup"): "jndi",
    ("com.sun.rowset.JdbcRowSetImpl", "setDataSourceName"): "jndi",
    ("java.sql.DriverManager", "getConnection"): "jdbc_url",
    ("org.springframework.jdbc.datasource.DriverManagerDataSource", "setUrl"): "jdbc_url",
    ("org.springframework.jdbc.datasource.DriverManagerDataSource", "<init>"): "jdbc_url",
    ("com.zaxxer.hikari.HikariConfig", "setJdbcUrl"): "jdbc_url",
    ("com.alibaba.druid.pool.DruidDataSource", "setUrl"): "jdbc_url",
    # XSS / Open Redirect / CRLF Header Injection
    ("javax.servlet.http.HttpServletResponse", "sendRedirect"): "redirect_header",
    ("jakarta.servlet.http.HttpServletResponse", "sendRedirect"): "redirect_header",
    ("javax.servlet.http.HttpServletResponse", "addHeader"): "redirect_header",
    ("jakarta.servlet.http.HttpServletResponse", "addHeader"): "redirect_header",
    ("javax.servlet.http.HttpServletResponse", "setHeader"): "redirect_header",
    ("jakarta.servlet.http.HttpServletResponse", "setHeader"): "redirect_header",
    ("javax.servlet.http.HttpServletResponse", "getWriter"): "xss_output",
    ("jakarta.servlet.http.HttpServletResponse", "getWriter"): "xss_output",
    ("org.springframework.web.servlet.view.RedirectView", "<init>"): "redirect_header",
    ("org.springframework.http.HttpHeaders", "setLocation"): "redirect_header",
    # Weak crypto / TLS bypass / Hardcoded key material
    ("javax.crypto.Cipher", "getInstance"): "crypto",
    ("java.security.MessageDigest", "getInstance"): "crypto",
    ("javax.net.ssl.SSLContext", "init"): "crypto",
    ("javax.net.ssl.HttpsURLConnection", "setDefaultHostnameVerifier"): "crypto",
    ("javax.net.ssl.HttpsURLConnection", "setHostnameVerifier"): "crypto",
    ("javax.net.ssl.HttpsURLConnection", "setDefaultSSLSocketFactory"): "crypto",
    ("javax.crypto.spec.SecretKeySpec", "<init>"): "crypto",
    ("io.jsonwebtoken.JwtBuilder", "signWith"): "crypto",
    ("io.jsonwebtoken.JwtParser", "setSigningKey"): "crypto",
    ("io.jsonwebtoken.JwtParserBuilder", "setSigningKey"): "crypto",
    # LDAP / XPath / NoSQL / Redis Lua injection
    ("javax.naming.directory.DirContext", "search"): "ldap_injection",
    ("javax.naming.directory.InitialDirContext", "search"): "ldap_injection",
    ("org.springframework.ldap.core.LdapTemplate", "search"): "ldap_injection",
    ("org.springframework.ldap.core.LdapTemplate", "authenticate"): "ldap_injection",
    ("javax.xml.xpath.XPath", "evaluate"): "xpath_injection",
    ("javax.xml.xpath.XPath", "compile"): "xpath_injection",
    ("org.bson.Document", "parse"): "nosql_injection",
    ("com.mongodb.BasicDBObject", "parse"): "nosql_injection",
    ("org.springframework.data.mongodb.core.query.BasicQuery", "<init>"): "nosql_injection",
    ("org.springframework.data.redis.core.RedisTemplate", "execute"): "nosql_injection",
    ("org.springframework.data.redis.core.StringRedisTemplate", "execute"): "nosql_injection",
    ("redis.clients.jedis.Jedis", "eval"): "nosql_injection",
    ("redis.clients.jedis.Jedis", "evalsha"): "nosql_injection",
}
_EXTERNAL_TYPES = _JAVA_LANG | _FRAMEWORK_TYPES | {owner for owner, _ in _SINKS} | {
    "java.io.ByteArrayInputStream", "java.io.File", "java.io.InputStream", "java.io.IOException",
    "java.io.PrintWriter", "java.io.Serializable",
    "java.nio.file.Path", "java.nio.file.Paths",
    "java.util.Base64", "java.util.Collection", "java.util.List", "java.util.Map", "java.util.Set",
    "java.sql.DataSource", "javax.sql.DataSource",
    "javax.script.ScriptEngineManager",
    "javax.xml.parsers.DocumentBuilderFactory", "javax.xml.parsers.SAXParserFactory",
    "javax.xml.transform.TransformerFactory", "javax.xml.validation.SchemaFactory",
    "javax.xml.xpath.XPathFactory",
    "org.apache.http.impl.client.HttpClients", "org.apache.hc.client5.http.impl.classic.HttpClients",
    "org.apache.commons.jexl3.JexlBuilder",
    "io.jsonwebtoken.Jwts",
}
_EXTERNAL_RETURNS = {
    (_RUNTIME, "getRuntime"): _RUNTIME,
    (_PROCESS_BUILDER, "start"): "java.lang.Process",
    (_PROCESS_BUILDER, "command"): _PROCESS_BUILDER,
    ("org.apache.commons.exec.CommandLine", "parse"): "org.apache.commons.exec.CommandLine",
    ("java.lang.Process", "getInputStream"): "java.io.InputStream",
    # SQL factories
    ("java.sql.Connection", "createStatement"): "java.sql.Statement",
    ("javax.sql.DataSource", "getConnection"): "java.sql.Connection",
    ("java.sql.DriverManager", "getConnection"): "java.sql.Connection",
    # XML / XPath / Script / Expression factories
    ("javax.xml.parsers.DocumentBuilderFactory", "newInstance"): "javax.xml.parsers.DocumentBuilderFactory",
    ("javax.xml.parsers.DocumentBuilderFactory", "newDocumentBuilder"): "javax.xml.parsers.DocumentBuilder",
    ("javax.xml.parsers.SAXParserFactory", "newInstance"): "javax.xml.parsers.SAXParserFactory",
    ("javax.xml.parsers.SAXParserFactory", "newSAXParser"): "javax.xml.parsers.SAXParser",
    ("javax.xml.stream.XMLInputFactory", "newInstance"): "javax.xml.stream.XMLInputFactory",
    ("javax.xml.stream.XMLInputFactory", "newFactory"): "javax.xml.stream.XMLInputFactory",
    ("javax.xml.transform.TransformerFactory", "newInstance"): "javax.xml.transform.TransformerFactory",
    ("javax.xml.transform.TransformerFactory", "newTransformer"): "javax.xml.transform.Transformer",
    ("javax.xml.bind.JAXBContext", "newInstance"): "javax.xml.bind.JAXBContext",
    ("javax.xml.bind.JAXBContext", "createUnmarshaller"): "javax.xml.bind.Unmarshaller",
    ("jakarta.xml.bind.JAXBContext", "newInstance"): "jakarta.xml.bind.JAXBContext",
    ("jakarta.xml.bind.JAXBContext", "createUnmarshaller"): "jakarta.xml.bind.Unmarshaller",
    ("javax.xml.xpath.XPathFactory", "newInstance"): "javax.xml.xpath.XPathFactory",
    ("javax.xml.xpath.XPathFactory", "newXPath"): "javax.xml.xpath.XPath",
    ("javax.script.ScriptEngineManager", "getEngineByName"): "javax.script.ScriptEngine",
    ("javax.script.ScriptEngineManager", "getEngineByExtension"): "javax.script.ScriptEngine",
    ("org.apache.commons.text.StringSubstitutor", "createInterpolator"): "org.apache.commons.text.StringSubstitutor",
    ("org.apache.commons.jexl3.JexlBuilder", "create"): "org.apache.commons.jexl3.JexlEngine",
    # HTTP & JWT fluent factories
    ("java.net.http.HttpClient", "newHttpClient"): "java.net.http.HttpClient",
    ("org.apache.http.impl.client.HttpClients", "createDefault"): "org.apache.http.impl.client.CloseableHttpClient",
    ("org.apache.hc.client5.http.impl.classic.HttpClients", "createDefault"): "org.apache.hc.client5.http.impl.classic.CloseableHttpClient",
    ("org.springframework.web.reactive.function.client.WebClient", "create"): "org.springframework.web.reactive.function.client.WebClient",
    ("io.jsonwebtoken.Jwts", "builder"): "io.jsonwebtoken.JwtBuilder",
    ("io.jsonwebtoken.Jwts", "parser"): "io.jsonwebtoken.JwtParser",
    ("io.jsonwebtoken.Jwts", "parserBuilder"): "io.jsonwebtoken.JwtParserBuilder",
    ("javax.servlet.http.HttpServletResponse", "getWriter"): "java.io.PrintWriter",
    ("jakarta.servlet.http.HttpServletResponse", "getWriter"): "java.io.PrintWriter",
}
_LITERAL_TYPES = {
    "string_literal": _STRING,
    "character_literal": "char",
    "true": "boolean",
    "false": "boolean",
    "decimal_integer_literal": "int",
    "hex_integer_literal": "int",
    "octal_integer_literal": "int",
    "binary_integer_literal": "int",
    "decimal_floating_point_literal": "double",
    "hex_floating_point_literal": "double",
}
_CONST_TYPES = (_PRIMITIVES - {"void"}) | {_STRING}

_OBJECT_METHODS = frozenset({
    "toString", "equals", "hashCode", "getClass", "notify", "notifyAll", "wait", "clone", "finalize",
})

# High-signal sink methods matched even when chained/decompiled receiver type is unknown (`owner == ""`).
_STRONG_WEAK_SINK_METHODS: dict[str, tuple[str, str]] = {
    "readObject": ("java.io.ObjectInputStream", "deserialization"),
    "readUnshared": ("java.io.ObjectInputStream", "deserialization"),
    "parseExpression": ("org.springframework.expression.ExpressionParser", "script_eval"),
    "createNativeQuery": ("javax.persistence.EntityManager", "sql_injection"),
    "executeQuery": ("java.sql.Statement", "sql_injection"),
    "executeUpdate": ("java.sql.Statement", "sql_injection"),
    "setJdbcUrl": ("com.zaxxer.hikari.HikariConfig", "jdbc_url"),
    "fromXML": ("com.thoughtworks.xstream.XStream", "deserialization"),
    "readClassAndObject": ("com.esotericsoftware.kryo.Kryo", "deserialization"),
    "transferTo": ("org.springframework.web.multipart.MultipartFile", "file_upload"),
    "getNextEntry": ("java.util.zip.ZipInputStream", "zip_slip"),
    "sendRedirect": ("javax.servlet.http.HttpServletResponse", "redirect_header"),
    "parseText": ("org.dom4j.DocumentHelper", "xxe"),
    "buildConstraintViolationWithTemplate": ("javax.validation.ConstraintValidatorContext", "script_eval"),
    "doLookup": ("javax.naming.InitialContext", "jndi"),
}

# Moderately generic sink methods matched when `owner == ""` ONLY if the file imports a matching sink owner/package.
_IMPORT_GATED_WEAK_SINK_METHODS: frozenset[str] = frozenset({
    "getConnection", "parseObject", "eval", "exec", "lookup",
    "search", "openConnection", "openStream", "setUrl", "apply",
})


def _text(node: Node | None) -> str:
    return node.text.decode("utf-8") if node is not None else ""


def _children(node: Node) -> list[Node]:
    return [child for child in node.named_children if child.type not in _COMMENTS]


def _walk(node: Node) -> Iterator[Node]:
    yield node
    for child in node.named_children:
        if child.type not in _TYPES:
            yield from _walk(child)


def _modifiers(node: Node) -> Node | None:
    return next((child for child in node.named_children if child.type == "modifiers"), None)


def _flags(node: Node) -> set[str]:
    modifiers = _modifiers(node)
    return {child.type for child in modifiers.children if not child.is_named} if modifiers else set()


def _annotations(node: Node) -> list[Node]:
    modifiers = _modifiers(node)
    return [
        child for child in modifiers.named_children if child.type in {"annotation", "marker_annotation"}
    ] if modifiers else []


def _annotation_name(node: Node) -> str:
    return _text(node.child_by_field_name("name")).rsplit(".", 1)[-1]


def annotation_values(node: Node, *keys: str) -> list[Node]:
    arguments = node.child_by_field_name("arguments")
    if arguments is None:
        return []
    values = []
    for child in _children(arguments):
        if child.type == "element_value_pair":
            if _text(child.child_by_field_name("key")) not in keys:
                continue
            child = child.child_by_field_name("value")
        elif "value" not in keys:
            continue
        values.extend(_children(child) if child.type == "element_value_array_initializer" else [child])
    return values


def java_string(node: Node) -> str:
    raw = _text(node)
    value = dedent(raw[3:-3].removeprefix("\n")) if raw.startswith('"""') else raw[1:-1]
    escapes = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", "s": " ", "\n": ""}

    def unescape(match: re.Match[str]) -> str:
        token = match[1]
        if token.startswith("u"):
            return chr(int(token.lstrip("u"), 16))
        if token[0] in "01234567":
            return chr(int(token, 8))
        return escapes.get(token, token)

    return re.sub(r"\\(u+[0-9a-fA-F]{4}|[0-3][0-7]{1,2}|[0-7]{1,2}|.)", unescape, value, flags=re.S)


def _raw_type(node: Node | None) -> str:
    if node is None:
        return ""
    if node.type == "generic_type":
        return _raw_type(node.named_children[0])
    if node.type == "array_type":
        return _raw_type(node.child_by_field_name("element")) + "[]" * _text(node).count("[")
    return re.sub(r"<[^<>]*>", "", _text(node)).replace(" ", "")


@dataclass
class _Source:
    path: str
    root: Node
    package: str
    imports: dict[str, str]
    wildcards: list[str]
    static_imports: dict[str, list[str]]


@dataclass
class _Class:
    source: _Source
    node: Node
    name: str
    enclosing: str | None
    parents: list[str] = field(default_factory=list)
    fields: dict[str, "_Binding"] = field(default_factory=dict)
    methods: dict[str, list["_Method"]] = field(default_factory=lambda: defaultdict(list))

    @property
    def id(self) -> str:
        return java_symbol_id(self.name)


@dataclass
class _Method:
    owner: _Class
    node: Node
    name: str
    parameters: list[tuple[str, str]]
    return_type: str
    body: Node | None = None
    varargs: bool = False

    @property
    def id(self) -> str:
        return java_symbol_id(self.owner.name, self.name, tuple(kind for _, kind in self.parameters))


@dataclass
class _Binding:
    type: str
    constant: frozenset[int] | None = None
    process_constant: frozenset[int] | None = None


@dataclass
class _Call:
    node: Node
    method: _Method
    owner: str
    name: str
    destination: str
    return_type: str
    constant_arguments: tuple[bool, ...]
    resolved: bool
    declaration: _Method | None = None
    sink_category: str | None = None
    constant: frozenset[int] | None = None
    sink_skill_id: str | None = None
    sink_source: str = "index"
    weak_match: bool = False


class JavaIndex:
    def __init__(
        self,
        index: _Index,
        root: Path,
        paths: list[Path],
        *,
        extra_rules: Any = None,
        rel_paths: dict[Path, str] | None = None,
    ):
        self.index = index
        self.extra_rules = extra_rules
        self.sinks: dict[tuple[str, str], str] = dict(_SINKS)
        self.sink_skills: dict[tuple[str, str], str] = {}
        self.sink_sources: dict[tuple[str, str], str] = {}
        self.simple_rule_sinks: dict[tuple[str, str], tuple[str, str, str]] = {}
        self.external_types: set[str] = set(_EXTERNAL_TYPES)
        self.extra_entry_annotations: dict[str, str] = {}
        self.extra_entry_bases: list[tuple[str, set[str], str]] = []
        if extra_rules is not None:
            for rule in getattr(extra_rules, "extra_sinks", ()):
                r_owner = str(rule.owner).removeprefix("java:").strip()
                r_method = str(rule.method).strip()
                r_skill = str(rule.skill_id).strip()
                r_cat = str(rule.category or r_skill).strip()
                if r_owner and r_method:
                    self.sinks[(r_owner, r_method)] = r_cat
                    self.sink_skills[(r_owner, r_method)] = r_skill
                    self.sink_sources[(r_owner, r_method)] = "recon_rule"
                    self.external_types.add(r_owner)
                    if "." not in r_owner:
                        self.simple_rule_sinks[(r_owner, r_method)] = (r_owner, r_cat, r_skill)
            for rule in getattr(extra_rules, "entry_annotations", ()):
                ann = str(rule.annotation).lstrip("@").rsplit(".", 1)[-1].strip()
                if ann:
                    self.extra_entry_annotations[ann] = str(rule.kind or "web").strip()
            for rule in getattr(extra_rules, "entry_base_classes", ()):
                base = str(rule.base_class).removeprefix("java:").strip()
                if base:
                    methods = {str(m).strip() for m in getattr(rule, "methods", ()) if str(m).strip()}
                    self.extra_entry_bases.append((base, methods, str(rule.kind or "web").strip()))
                    self.external_types.add(base)
            for rule in getattr(extra_rules, "extra_controls", ()):
                tname = str(rule.type_name).removeprefix("java:").lstrip("@").strip()
                if tname:
                    self.external_types.add(tname)

        self.classes: dict[str, _Class] = {}
        self.methods: dict[str, _Method] = {}
        self.calls: list[_Call] = []
        parser = Parser(_JAVA)
        for path in paths:
            tree = parser.parse(path.read_bytes())
            rel = rel_paths[path] if (rel_paths and path in rel_paths) else path.relative_to(root).as_posix()
            source = self._source(rel, tree.root_node)
            self._collect_classes(source, source.root)
        for cls in self.classes.values():
            self._declare(cls)
        for method in self.methods.values():
            if method.body is not None:
                if method.name != "<init>":
                    self._entry(method, _annotations(method.node))
                _MethodCalls(self, method).collect()

    @staticmethod
    def _source(path: str, root: Node) -> _Source:
        package = ""
        imports: dict[str, str] = {}
        wildcards = []
        static_imports: dict[str, list[str]] = defaultdict(list)
        for node in root.named_children:
            if node.type == "package_declaration":
                package = _text(node.named_children[-1])
            if node.type == "import_declaration":
                qualified = _text(node.named_children[0])
                wildcard = any(child.type == "asterisk" for child in node.named_children)
                if any(child.type == "static" for child in node.children):
                    if wildcard:
                        static_imports["*"].append(qualified)
                    else:
                        owner, _, name = qualified.rpartition(".")
                        static_imports[name].append(owner)
                elif wildcard:
                    wildcards.append(qualified)
                else:
                    imports[qualified.rsplit(".", 1)[-1]] = qualified
        return _Source(path, root, package, imports, wildcards, static_imports)

    def _collect_classes(self, source: _Source, body: Node, enclosing: str | None = None) -> None:
        for node in body.named_children:
            if node.type in _TYPES:
                simple = _text(node.child_by_field_name("name"))
                scope = enclosing or source.package
                name = f"{scope}.{simple}" if scope else simple
                self.classes[name] = _Class(source, node, name, enclosing)
                self._collect_classes(source, node.child_by_field_name("body"), name)
            elif node.type == "enum_body_declarations":
                self._collect_classes(source, node, enclosing)

    def resolve_type(self, owner: _Class, raw: str) -> str:
        base, suffix, dimensions = raw.partition("[")
        if not base or base in _PRIMITIVES or base == "var":
            return raw
        first, dot, rest = base.partition(".")
        source = owner.source
        if first in source.imports:
            return source.imports[first] + dot + rest + suffix + dimensions
        if base in self.classes or base in self.external_types or (dot and first[0].islower()):
            return raw
        local = f"{source.package}.{base}" if source.package else base
        scope = owner
        while scope:
            candidate = f"{scope.name}.{base}"
            if candidate in self.classes:
                return candidate + suffix + dimensions
            scope = self.classes.get(scope.enclosing)
        if local in self.classes:
            return local + suffix + dimensions
        candidates = {
            f"{package}.{base}" for package in [*source.wildcards, "java.lang"]
            if f"{package}.{base}" in self.external_types or f"{package}.{base}" in self.classes
        }
        if len(candidates) == 1:
            return candidates.pop() + suffix + dimensions
        return local + suffix + dimensions

    def lineage(self, owner: str) -> Iterator[str]:
        queue = [owner]
        seen = set()
        for name in queue:
            if name in seen:
                continue
            seen.add(name)
            yield name
            if name in self.classes:
                queue.extend(self.classes[name].parents)

    def _declare(self, cls: _Class) -> None:
        node = cls.node
        body = node.child_by_field_name("body")
        signature = node.text[:body.start_byte - node.start_byte].decode().strip()
        self.index.add_symbol(
            SymbolRecord(id=cls.id, kind="class", path=cls.source.path,
                         start_line=node.start_point.row + 1, end_line=node.end_point.row + 1,
                         signature=signature),
            annotations=[_text(ann) for ann in _annotations(node)],
            declaration_kind=node.type.removesuffix("_declaration"),
        )
        for child in node.named_children:
            if child.type not in {"superclass", "super_interfaces", "extends_interfaces"}:
                continue
            types = child.named_children[0].named_children if child.type != "superclass" else child.named_children
            for parent in types:
                name = self.resolve_type(cls, _raw_type(parent))
                kind = "implements" if child.type == "super_interfaces" else "extends"
                cls.parents.append(name)
                self.index.add_edge(cls.id, java_symbol_id(name), kind, resolved=name in self.classes)

        components = self._parameters(cls, node.child_by_field_name("parameters"))
        members = list(body.named_children)
        if node.type == "enum_declaration":
            members.extend(
                m for group in body.named_children if group.type == "enum_body_declarations"
                for m in group.named_children
            )
        for member in members:
            if member.type in {"field_declaration", "constant_declaration"}:
                self._declare_fields(cls, member)
            elif member.type in _METHODS:
                constructor = member.type != "method_declaration"
                params = member.child_by_field_name("parameters")
                self._declare_method(_Method(
                    owner=cls, node=member,
                    name="<init>" if constructor else _text(member.child_by_field_name("name")),
                    parameters=components if member.type == "compact_constructor_declaration" else self._parameters(cls, params),
                    return_type=cls.name if constructor else self.resolve_type(cls, _raw_type(member.child_by_field_name("type"))),
                    body=member.child_by_field_name("body"),
                    varargs=params is not None and any(p.type == "spread_parameter" for p in params.named_children),
                ))
        for name, kind in components:
            cls.fields[name] = _Binding(kind)
            if name not in cls.methods:
                self._declare_method(_Method(cls, cls.node, name, [], kind), synthetic=True)
        if "<init>" not in cls.methods and cls.node.type in {"class_declaration", "record_declaration"}:
            self._declare_method(_Method(cls, cls.node, "<init>", components, cls.name), synthetic=True)

    def _declare_fields(self, cls: _Class, node: Node) -> None:
        base = self.resolve_type(cls, _raw_type(node.child_by_field_name("type")))
        for declaration in node.children_by_field_name("declarator"):
            name = _text(declaration.child_by_field_name("name"))
            kind = base + "[]" * _text(declaration.child_by_field_name("dimensions")).count("[")
            value = declaration.child_by_field_name("value")
            constant = None
            if kind in _CONST_TYPES and ("final" in _flags(node) or node.type == "constant_declaration"):
                constant = _constant(value, cls.fields)
            cls.fields[name] = _Binding(kind, constant)
            self.index.add_symbol(
                SymbolRecord(id=java_symbol_id(f"{cls.name}.{name}"), kind="field", path=cls.source.path,
                             start_line=declaration.start_point.row + 1, end_line=declaration.end_point.row + 1,
                             signature=f"{kind} {name}"),
                annotations=[_text(ann) for ann in _annotations(node)], type=kind,
            )

    def _parameters(self, cls: _Class, params: Node | None) -> list[tuple[str, str]]:
        result = []
        for param in _children(params) if params is not None else []:
            if param.type == "spread_parameter":
                declaration = next(p for p in param.named_children if p.type == "variable_declarator")
                name = _text(declaration.child_by_field_name("name"))
                kind = next(p for p in param.named_children if p.type not in {"variable_declarator", "modifiers"})
                result.append((name, self.resolve_type(cls, _raw_type(kind)) + "[]"))
            elif param.type == "formal_parameter":
                name = _text(param.child_by_field_name("name"))
                kind = self.resolve_type(cls, _raw_type(param.child_by_field_name("type")))
                dimensions = _text(param.child_by_field_name("dimensions")).count("[")
                result.append((name, kind + "[]" * dimensions))
        return result

    def _declare_method(self, method: _Method, *, synthetic: bool = False) -> None:
        cls, node = method.owner, method.node
        cls.methods[method.name].append(method)
        self.methods[method.id] = method
        if synthetic:
            signature = f"{method.return_type} {method.name}({', '.join(kind for _, kind in method.parameters)})"
        elif method.body is not None:
            signature = node.text[:method.body.start_byte - node.start_byte].decode().strip()
        else:
            signature = _text(node).removesuffix(";").strip()
        annotations = [] if synthetic else _annotations(node)
        self.index.add_symbol(
            SymbolRecord(id=method.id, kind="method", path=cls.source.path,
                         start_line=node.start_point.row + 1, end_line=node.end_point.row + 1,
                         signature=signature),
            annotations=[_text(ann) for ann in annotations], owner=cls.name, name=method.name,
            parameters=[kind for _, kind in method.parameters], return_type=method.return_type,
            abstract=method.body is None and not synthetic, varargs=method.varargs,
        )
    def _entry(self, method: _Method, annotations: list[Node]) -> None:
        cls, name = method.owner, method.name
        class_annotations = _annotations(cls.node)
        method_names = {_annotation_name(ann) for ann in annotations}
        class_names = {_annotation_name(ann) for ann in class_annotations}
        cls_lineage = set(self.lineage(cls.name))
        ancestors = {p.rsplit(".", 1)[-1] for p in cls_lineage}
        parent_lineage = cls_lineage - {cls.name}
        parent_ancestors = {p.rsplit(".", 1)[-1] for p in parent_lineage}
        flags = _flags(method.node)
        comment = method.node.prev_named_sibling
        class_comment = cls.node.prev_named_sibling
        explicit = any(
            sibling is not None and sibling.type in _COMMENTS and "@entry" in _text(sibling)
            for sibling in (comment, class_comment)
        )
        pojo = (
            explicit
            or cls.name.endswith(("Queries", "Diagnostics", "Deserializers")) and not name.startswith("_")
            or "public" in flags and cls.name.endswith(("Query", "Service"))
        )
        previous_targets = len(self.index.targets)
        if {"RestController", "Controller"} & class_names and _WEB_MAPPINGS & method_names:
            self.index.add_target(method.id, "entry", "web", _route(class_annotations, annotations, _WEB_MAPPINGS))
        elif "Path" in method_names or "Path" in class_names and method_names & {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}:
            self.index.add_target(method.id, "entry", "jaxrs", _route(class_annotations, annotations, {"Path"}))
        elif "HttpServlet" in ancestors and name in {"doGet", "doPost", "doPut", "doDelete", "doPatch", "service"}:
            self.index.add_target(method.id, "entry", "servlet", name)
        elif "Filter" in ancestors and name == "doFilter":
            self.index.add_target(method.id, "entry", "filter", name)
        elif "HandlerInterceptor" in ancestors and name == "preHandle":
            self.index.add_target(method.id, "entry", "interceptor", name)
        elif ancestors & {"HttpMessageConverter", "AbstractHttpMessageConverter"} and name == "read":
            self.index.add_target(method.id, "entry", "converter", name)
        elif "OnMessage" in method_names:
            self.index.add_target(method.id, "entry", "websocket", name)
        elif ancestors & {"ChannelInboundHandler", "ChannelInboundHandlerAdapter", "SimpleChannelInboundHandler"} and name in {"channelRead", "channelRead0"}:
            self.index.add_target(method.id, "entry", "netty", name)
        elif method_names & {"QueryMapping", "MutationMapping", "SubscriptionMapping"}:
            self.index.add_target(method.id, "entry", "graphql", name)
        elif "ActionSupport" in ancestors and name == "execute" and "public" in flags:
            self.index.add_target(method.id, "entry", "web", name)
        if ("DubboService" in class_names or "HessianServiceExporter" in ancestors) and "public" in flags:
            self.index.add_target(method.id, "entry", "rpc", name)
        if method_names & {"KafkaListener", "RabbitListener"} or (
            class_names & {"KafkaListener", "RabbitListener"} and method_names & {"KafkaHandler", "RabbitHandler"}
        ):
            self.index.add_target(method.id, "entry", "mq", name)
        if "Scheduled" in method_names:
            self.index.add_target(method.id, "entry", "scheduled", name)
        # Project-specific Recon discovery rules (annotations & base classes)
        for ann_simple, entry_kind in self.extra_entry_annotations.items():
            if ann_simple in method_names:
                self.index.add_target(
                    method.id, "entry", entry_kind,
                    _route(class_annotations, annotations, {ann_simple}) or name,
                    source="recon_rule",
                )
            elif ann_simple in class_names and "public" in flags and name not in _OBJECT_METHODS and not name.startswith("_"):
                self.index.add_target(method.id, "entry", entry_kind, name, source="recon_rule")
        for base_cls, allowed_methods, entry_kind in self.extra_entry_bases:
            base_simple = base_cls.rsplit(".", 1)[-1]
            if base_cls in parent_lineage or base_simple in parent_ancestors:
                if allowed_methods:
                    if name in allowed_methods:
                        self.index.add_target(method.id, "entry", entry_kind, name, source="recon_rule")
                elif "public" in flags and name not in _OBJECT_METHODS:
                    self.index.add_target(method.id, "entry", entry_kind, name, source="recon_rule")
        if pojo and "private" not in flags and len(self.index.targets) == previous_targets:
            self.index.add_target(method.id, "entry", "pojo", name)

    def resolve_method(self, owner: str, name: str, arguments: tuple[str, ...]) -> _Method | None:
        candidates: dict[tuple[str, ...], _Method] = {}
        lineage = (owner,) if name == "<init>" else self.lineage(owner)
        for parent in lineage:
            cls = self.classes.get(parent)
            if cls is None:
                continue
            for method in cls.methods.get(name, []):
                types = tuple(kind for _, kind in method.parameters)
                if len(types) == len(arguments) or (method.varargs and len(arguments) >= len(types) - 1):
                    candidates.setdefault(types, method)
        ranked = []
        for params, method in candidates.items():
            if method.varargs and (len(params) != len(arguments) or params[-1] != arguments[-1]):
                params = params[:-1] + (params[-1][:-2],) * (len(arguments) - len(params) + 1)
            score = 0
            for actual, expected in zip(arguments, params):
                if actual == expected:
                    score += 2
                elif actual and expected in self.lineage(actual):
                    score += 1
                elif actual and (expected in _PRIMITIVES or actual in _PRIMITIVES):
                    if expected not in _WIDENING.get(actual, ()):
                        break
                elif actual and expected != "java.lang.Object" and actual in self.classes and expected in self.classes:
                    break
            else:
                ranked.append((score, method))
        if not ranked:
            return None
        best = max(score for score, _ in ranked)
        matches = [method for score, method in ranked if score == best]
        return matches[0] if len(matches) == 1 else None

    def write_calls(self) -> None:
        mapper_methods = {edge.src for edge in self.index.edges.values() if edge.kind == "mapper"}
        implemented_methods = set()
        for method in self.methods.values():
            if method.body is None or method.name == "<init>":
                continue
            for parent in self.lineage(method.owner.name):
                if parent == method.owner.name:
                    continue
                declaration = java_symbol_id(parent, method.name, tuple(kind for _, kind in method.parameters))
                if self.index.details.get(declaration, {}).get("abstract"):
                    implemented_methods.add(declaration)
                    self.index.add_edge(declaration, method.id, "dispatch")
        calls_to: dict[str, list[_Call]] = defaultdict(list)
        for call in self.calls:
            self.index.add_edge(
                call.method.id, call.destination, "call",
                resolved=call.resolved or call.destination in mapper_methods or call.destination in implemented_methods,
            )
            if call.declaration is not None:
                calls_to[call.destination].append(call)
        for call in self.calls:
            if call.sink_category is None:
                continue
            original = self._sink_target(call, call, constant=call.constant == frozenset())
            if not call.constant or not _fixed_dispatch(call.method):
                continue
            for caller in calls_to[call.method.id]:
                # Only specialize a proven forwarding expression at one local call.
                if self._constant_arguments(call, caller):
                    self._sink_target(call, caller, constant=True, origin_id=original)

    @staticmethod
    def _constant_arguments(sink: _Call, caller: _Call) -> bool:
        method = sink.method
        for index in sink.constant:
            if method.varargs and index == len(method.parameters) - 1:
                args = caller.constant_arguments[index:]
            else:
                args = caller.constant_arguments[index:index + 1]
            if not args or not all(args):
                return False
        return True

    def _sink_target(self, sink: _Call, site: _Call, *, constant: bool, origin_id: str | None = None) -> str:
        path = site.method.owner.source.path
        pattern = f"{sink.owner}#{sink.name}"
        extra_details: dict[str, Any] = {}
        if sink.sink_skill_id:
            extra_details["skill_id"] = sink.sink_skill_id
        if sink.weak_match:
            extra_details["weak_match"] = True
        return self.index.add_target(
            sink.destination, "sink", sink.sink_category, pattern,
            site_key=f"{path}:{site.node.start_point.row + 1}:{site.node.start_point.column + 1}"
                     f":{sink.method.id}:{sink.node.start_byte}",
            source=sink.sink_source,
            caller_symbol=sink.method.id,
            context_symbol=site.method.id if site is not sink else None,
            origin_id=origin_id,
            path=path, line=site.node.start_point.row + 1, end_line=site.node.end_point.row + 1,
            all_args_constant=constant,
            **extra_details,
        )


def _fixed_dispatch(method: _Method) -> bool:
    return (
        method.name == "<init>" or bool(_flags(method.node) & {"static", "final", "private"})
        or "final" in _flags(method.owner.node) or method.owner.node.type == "record_declaration"
    )


def _route(class_annotations: list[Node], method_annotations: list[Node], names: set[str]) -> str:
    paths = []
    for annotations in (class_annotations, method_annotations):
        values = [
            java_string(value) for ann in annotations if _annotation_name(ann) in names
            for value in annotation_values(ann, "value", "path") if value.type == "string_literal"
        ]
        paths.append(values or [""])
    return ",".join("/" + "/".join(part.strip("/") for part in (a, b) if part.strip("/"))
                    for a in paths[0] for b in paths[1])


def _constant(node: Node | None, bindings: dict[str, _Binding]) -> frozenset[int] | None:
    if node is None:
        return None
    if node.type in _LITERAL_TYPES:
        return frozenset()
    if node.type == "identifier":
        binding = bindings.get(_text(node))
        return binding.constant if binding is not None else None
    if node.type == "cast_expression":
        if _raw_type(node.child_by_field_name("type")) not in _PRIMITIVES | {"String", _STRING}:
            return None
        return _constant(node.child_by_field_name("value"), bindings)
    if node.type in {"binary_expression", "unary_expression", "parenthesized_expression", "ternary_expression"}:
        result = frozenset()
        for child in _children(node):
            constant = _constant(child, bindings)
            if constant is None:
                return None
            result |= constant
        return result
    return None


class _MethodCalls:
    def __init__(self, java: JavaIndex, method: _Method):
        self.java = java
        self.method = method
        self.owner = method.owner
        self.fields = {
            name: binding for owner in reversed(list(java.lineage(self.owner.name)))
            if owner in java.classes for name, binding in java.classes[owner].fields.items()
        }
        self.uses = Counter(_text(node) for node in _walk(method.body) if node.type == "identifier")
        self.calls: dict[Node, _Call] = {}

    def collect(self) -> None:
        bindings = self.fields.copy()
        for index, (name, kind) in enumerate(self.method.parameters):
            constant = frozenset({index}) if self.uses[name] == 1 else None
            bindings[name] = _Binding(kind, constant)
        self._visit(self.method.body, bindings)

    def _visit(self, node: Node, bindings: dict[str, _Binding]) -> None:
        kind = node.type
        if kind in _TYPES or kind == "class_body":
            return
        if kind in {"block", "constructor_body", "for_statement", "enhanced_for_statement",
                    "catch_clause", "try_with_resources_statement", "lambda_expression", "switch_block"}:
            bindings = bindings.copy()
        if kind == "enhanced_for_statement":
            value = node.child_by_field_name("value")
            self._visit(value, bindings)
            name = _text(node.child_by_field_name("name"))
            bindings[name] = _Binding(self._type(node.child_by_field_name("type")))
            self._visit(node.child_by_field_name("body"), bindings)
            return
        for child in _children(node):
            self._visit(child, bindings)
        if kind in {"local_variable_declaration", "resource", "catch_formal_parameter"}:
            if kind == "catch_formal_parameter":
                exception_type = next(child for child in node.named_children if child.type == "catch_type")
                exception = exception_type.named_children[0] if len(exception_type.named_children) == 1 else None
                bindings[_text(node.child_by_field_name("name"))] = _Binding(self._type(exception))
            else:
                self._bind_locals(node, bindings)
        elif kind in {"method_invocation", "object_creation_expression"}:
            call = self._resolve(node, bindings)
            self.calls[node] = call
            self.java.calls.append(call)

    def _type(self, node: Node | None) -> str:
        return self.java.resolve_type(self.owner, _raw_type(node))

    def _bind_locals(self, node: Node, bindings: dict[str, _Binding]) -> None:
        declared = self._type(node.child_by_field_name("type"))
        declarations = node.children_by_field_name("declarator") if node.type == "local_variable_declaration" else [node]
        for declaration in declarations:
            name = _text(declaration.child_by_field_name("name"))
            if not name:
                continue
            value = declaration.child_by_field_name("value")
            kind = self._expression_type(value, bindings) if declared == "var" else declared
            kind += "[]" * _text(declaration.child_by_field_name("dimensions")).count("[")
            constant = _constant(value, bindings) if "final" in _flags(node) and kind in _CONST_TYPES else None
            process_constant = None
            if kind == _PROCESS_BUILDER and self.uses[name] == 2:
                initializer = self.calls.get(value)
                if initializer and initializer.name == "<init>" and initializer.owner == _PROCESS_BUILDER:
                    process_constant = initializer.constant
            bindings[name] = _Binding(kind, constant, process_constant)

    def _expression_type(self, node: Node | None, bindings: dict[str, _Binding]) -> str:
        if node is None:
            return ""
        kind = node.type
        if kind == "identifier":
            raw = _text(node)
            if raw in bindings:
                return bindings[raw].type
            name = self.java.resolve_type(self.owner, raw)
            return name if name in self.java.classes or name in self.java.external_types or raw in self.owner.source.imports else ""
        if kind in _LITERAL_TYPES:
            literal_type = _LITERAL_TYPES[kind]
            if literal_type == "int" and _text(node)[-1] in "lL":
                return "long"
            if literal_type == "double" and _text(node)[-1] in "fF":
                return "float"
            return literal_type
        if kind == "this":
            return self.owner.name
        if kind == "super":
            return self.owner.parents[0] if self.owner.parents else "java.lang.Object"
        if kind in {"object_creation_expression", "cast_expression"}:
            return self._type(node.child_by_field_name("type"))
        if kind == "array_creation_expression":
            dims = sum(_text(part).count("[") for part in node.children_by_field_name("dimensions"))
            return self._type(node.child_by_field_name("type")) + "[]" * max(dims, 1)
        if kind == "array_access":
            return self._expression_type(node.child_by_field_name("array"), bindings).removesuffix("[]")
        if kind == "class_literal":
            return "java.lang.Class"
        if kind == "method_invocation":
            return self.calls[node].return_type if node in self.calls else ""
        if kind == "parenthesized_expression":
            return self._expression_type(_children(node)[0], bindings)
        if kind == "binary_expression":
            types = {self._expression_type(child, bindings) for child in _children(node)}
            if _text(node.child_by_field_name("operator")) == "+" and _STRING in types:
                return _STRING
        if kind == "field_access":
            receiver = node.child_by_field_name("object")
            field_name = _text(node.child_by_field_name("field"))
            receiver_type = self._expression_type(receiver, bindings)
            for parent in self.java.lineage(receiver_type):
                cls = self.java.classes.get(parent)
                if cls and field_name in cls.fields:
                    return cls.fields[field_name].type
            name = self.java.resolve_type(self.owner, _text(node))
            if name in self.java.classes or name in self.java.external_types:
                return name
        return ""

    def _imported_sink_match(self, name: str) -> tuple[str, str, str | None, str] | None:
        """Find a sink `(owner, category, skill_id, source)` in `self.java.sinks` imported by this file."""
        source = self.owner.source
        imported_fqcns = set(source.imports.values())
        imported_pkgs = {fqcn.rpartition(".")[0] for fqcn in imported_fqcns if "." in fqcn}
        wildcards = set(source.wildcards)
        matches: list[tuple[int, str, str, str | None, str]] = []
        for (cand_owner, cand_method), cand_cat in self.java.sinks.items():
            if cand_method != name:
                continue
            cand_pkg = cand_owner.rpartition(".")[0]
            if cand_owner in imported_fqcns:
                priority = 0
            elif cand_pkg and cand_pkg in wildcards:
                priority = 1
            elif (
                cand_pkg
                and cand_pkg in imported_pkgs
                and not cand_owner.startswith(("java.", "javax.", "jakarta."))
            ):
                priority = 2
            else:
                continue
            matches.append((
                priority,
                cand_owner,
                cand_cat,
                self.java.sink_skills.get((cand_owner, cand_method)),
                self.java.sink_sources.get((cand_owner, cand_method), "index"),
            ))
        if not matches:
            return None
        matches.sort(key=lambda item: (item[0], item[1]))
        _, owner, cat, skill_id, src = matches[0]
        return owner, cat, skill_id, src

    def _resolve(self, node: Node, bindings: dict[str, _Binding]) -> _Call:
        receiver = node.child_by_field_name("object")
        arguments = tuple(_children(node.child_by_field_name("arguments")))
        arg_types = tuple(self._expression_type(arg, bindings) for arg in arguments)
        constructor = node.type == "object_creation_expression"
        owner = self._type(node.child_by_field_name("type")) if constructor else (
            self._expression_type(receiver, bindings) if receiver is not None else self.owner.name
        )
        name = "<init>" if constructor else _text(node.child_by_field_name("name"))
        declaration = self.java.resolve_method(owner, name, arg_types)
        sinks = self.java.sinks
        api = (owner, name)
        if declaration is None and receiver is None and not constructor:
            imports = self.owner.source.static_imports
            imported = [
                cls for cls in imports.get(name, []) + imports.get("*", [])
                if (cls, name) in sinks or (cls, name) in _EXTERNAL_RETURNS
                or self.java.resolve_method(cls, name, arg_types) is not None
            ]
            if len(imported) == 1:
                owner = imported[0]
                declaration = self.java.resolve_method(owner, name, arg_types)
                api = (owner, name)
        if declaration is None and api not in sinks:
            api = next(((parent, name) for parent in self.java.lineage(owner)
                        if (parent, name) in sinks and name != "<init>"), api)

        call_owner = declaration.owner.name if declaration else api[0]
        sink_source = "index"
        sink_skill_id: str | None = None
        weak_match = False

        # Match Recon-injected custom sinks even when `declaration` exists locally inside the snapshot.
        rule_api: tuple[str, str] | None = None
        if call_owner:
            if (call_owner, name) in self.java.sink_sources:
                rule_api = (call_owner, name)
            else:
                rule_api = next(
                    ((parent, name) for parent in self.java.lineage(call_owner)
                     if (parent, name) in self.java.sink_sources and name != "<init>"),
                    None,
                )
        if rule_api is not None:
            api = rule_api
            category = sinks.get(rule_api)
            sink_source = self.java.sink_sources[rule_api]
            sink_skill_id = self.java.sink_skills.get(rule_api)
        elif call_owner and (call_owner.rsplit(".", 1)[-1], name) in self.java.simple_rule_sinks:
            _, category, sink_skill_id = self.java.simple_rule_sinks[(call_owner.rsplit(".", 1)[-1], name)]
            sink_source = "recon_rule"
        elif declaration is None:
            category = sinks.get(api)
            if category is None and not constructor and owner == "":
                # High-precision weak-match fallback when chained/decompiled receiver type is unknown.
                if name in _STRONG_WEAK_SINK_METHODS:
                    imp_hit = self._imported_sink_match(name)
                    if imp_hit is not None:
                        call_owner, category, sink_skill_id, sink_source = imp_hit
                    else:
                        call_owner, category = _STRONG_WEAK_SINK_METHODS[name]
                    api = (call_owner, name)
                    weak_match = True
                elif name in _IMPORT_GATED_WEAK_SINK_METHODS or any(
                    r_method == name for _, r_method in self.java.sink_sources
                ):
                    imp_hit = self._imported_sink_match(name)
                    if imp_hit is not None:
                        call_owner, category, sink_skill_id, sink_source = imp_hit
                        api = (call_owner, name)
                        weak_match = True
        else:
            category = None

        types = arg_types
        if api == (_PROCESS_BUILDER, "<init>") or (api == (_PROCESS_BUILDER, "command") and arguments):
            types = ("java.util.List",) if arg_types == ("java.util.List",) else (_STRING + "[]",)
        destination = declaration.id if declaration else java_symbol_id(
            call_owner or _text(receiver) or "?", name, tuple(kind or "?" for kind in types),
        )
        return_type = declaration.return_type if declaration else (
            owner if constructor else _EXTERNAL_RETURNS.get(api, "")
        )
        if api == (_PROCESS_BUILDER, "command") and not arguments:
            category = None
            return_type = "java.util.List"
        constants = [_constant(arg, bindings) for arg in arguments]
        constant = None
        if category is not None:
            if weak_match:
                constant = None  # Never constant-prune a weak-matched sink call.
            elif api == (_PROCESS_BUILDER, "start"):
                previous = self.calls.get(receiver)
                if previous and previous.owner == _PROCESS_BUILDER and previous.name in {"<init>", "command"}:
                    constant = previous.constant
                elif receiver is not None and receiver.type == "identifier":
                    binding = bindings.get(_text(receiver))
                    constant = binding.process_constant if binding else None
            elif constants and all(value is not None for value in constants):
                constant = frozenset().union(*constants)
            if destination not in self.java.index.symbols:
                self.java.index.add_symbol(
                    SymbolRecord(id=destination, kind="method", signature=f"{call_owner}#{name}({','.join(types)})"),
                    owner=call_owner, name=name, parameters=list(types), external=True,
                )
        return _Call(
            node=node, method=self.method, owner=call_owner, name=name, destination=destination,
            return_type=return_type,
            constant_arguments=tuple(value == frozenset() for value in constants), resolved=(
                declaration.body is not None or not self.java.index.details[declaration.id]["abstract"]
                if declaration else category is not None or api in _EXTERNAL_RETURNS
            ),
            declaration=declaration, sink_category=category, constant=constant,
            sink_skill_id=sink_skill_id, sink_source=sink_source, weak_match=weak_match,
        )
